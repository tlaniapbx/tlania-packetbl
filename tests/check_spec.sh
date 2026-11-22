#!/bin/sh
# Verificaciones estáticas del empaquetado: spec, unidad systemd, sysconfig, archivos de fail2ban
# y archivos de compilación.

cd "$(dirname "$0")/.." || exit 1
SPEC=tlania-packetbl.spec
UNIT=packetbl.service
fail=0
ok() { echo "ok - $1"; }
ko() { echo "not ok - $1"; fail=1; }
# El spec sin comentarios ni %changelog, para verificaciones de "no debe contener"
BODY=$(mktemp) || exit 1
trap 'rm -f "$BODY"' EXIT
sed '/^%changelog/,$d' "$SPEC" | grep -v '^[[:space:]]*#' > "$BODY"
yes_() { if eval "$1" >/dev/null 2>&1; then ok "$2"; else ko "$2"; fi; }
no_() { if eval "$1" >/dev/null 2>&1; then ko "$2"; else ok "$2"; fi; }

# Build (S2, D2)
no_ "grep -Eq '^Source[12]:' $SPEC" 'no Source1/Source2 (bundled libpool)'
no_ "grep -Eq '/usr/include|/usr/lib64|libpool' $BODY" 'spec writes nothing to /usr/include or /usr/lib64'
no_ "grep -Eq 'libpool|pool_new|pool_free|pool_t' configure.in configure Makefile.in packetbl.c pbl_core.c" 'no libpool in the build or the code'
no_ "test -e build/5.0/files/libpool.a -a -n \"\$(grep -l 'files/libpool' $SPEC)\"" 'spec does not use the prebuilt libpool.a'
yes_ "grep -q 'pkg-config' configure.in && grep -q 'libnetfilter_queue' configure.in && grep -q 'ldns' configure.in" 'configure.in finds libnetfilter_queue and ldns with pkg-config'
yes_ "grep -q 'PBL_PKG' configure.in && grep -q 'NFQ_CFLAGS' configure && grep -q 'LDNS_LIBS' configure" 'configure regenerated from configure.in'
no_ "grep -q 'rpm -q' configure" 'configure does not query rpm'
no_ "grep -q -- '-I */usr/include' Makefile.in" 'Makefile.in has no hard-coded include paths'
for br in gcc make dotconf-devel libnetfilter_queue-devel ldns-devel systemd-rpm-macros; do
    yes_ "grep -Eq '^BuildRequires:[[:space:]]+$br\$' $SPEC" "BuildRequires $br"
done
no_ "grep -q 'BuildRequires:.*/usr/include' $SPEC" 'no file-path BuildRequires'

# Requisitos de ejecución (S3, D3)
for r in nftables tlania-security fail2ban-server curl; do
    yes_ "grep -Eq '^Requires:[[:space:]]+$r' $SPEC" "Requires $r"
done

# systemd
yes_ "grep -Fq '%{_unitdir}/packetbl.service' $SPEC" 'unit installed in %{_unitdir}'
no_ "grep -q '/etc/systemd/system' $SPEC" 'nothing in /etc/systemd/system'
yes_ "grep -Fq '%systemd_post packetbl.service' $SPEC" '%systemd_post'
yes_ "grep -Fq '%systemd_preun packetbl.service' $SPEC" '%systemd_preun'
yes_ "grep -Fq '%systemd_postun_with_restart packetbl.service' $SPEC" '%systemd_postun_with_restart'
no_ "grep -Eq '^systemctl (stop|start|restart)' $SPEC" 'no raw systemctl stop/start in scriptlets'
yes_ "grep -qx 'Type=simple' $UNIT && grep -q '^ExecStart=/usr/bin/packetbl -F ' $UNIT" 'Type=simple with -F (foreground)'
yes_ "grep -qx 'RuntimeDirectory=packetbl' $UNIT" 'RuntimeDirectory=packetbl'
yes_ "grep -q '^After=.*tlania-firewall.service' $UNIT && grep -q '^After=.*network-online.target' $UNIT" 'After=tlania-firewall.service network-online.target'
yes_ "grep -qx 'ExecStartPre=/usr/sbin/nft -f /usr/share/packetbl/packetbl.nft' $UNIT" 'ExecStartPre loads the chain file'
yes_ "grep -Fq '%{_datadir}/packetbl/packetbl.nft' $SPEC" 'spec installs the chain file where the unit reads it'
yes_ "grep -qx 'ExecStopPost=-/usr/sbin/nft delete chain inet tlania packetbl' $UNIT" 'ExecStopPost deletes the chain, errors ignored'
no_ "grep -Eq 'PIDFile|-p */var/run' $UNIT packetbl.sysconfig" 'no PID file in the unit or sysconfig'
# Debian (Phase 14, T14.5): options file in /etc/default, optional ("-"), no EL path in the unit
yes_ "grep -qx 'EnvironmentFile=-/etc/default/packetbl' $UNIT" 'EnvironmentFile=-/etc/default/packetbl'
no_ "grep -q '/etc/sysconfig' $UNIT" 'no /etc/sysconfig path in the unit'
yes_ "grep -q '^ExecStart=/usr/bin/packetbl -F \$OPTIONS\$' $UNIT && grep -q '^OPTIONS=' packetbl.sysconfig" 'ExecStart takes OPTIONS from the options file'
yes_ "grep -Fq '%config(noreplace) %{_sysconfdir}/sysconfig/packetbl' $SPEC" 'sysconfig is %config(noreplace)'

# Socket de estadísticas y correcciones de C (S4)
yes_ "grep -q '\"/run/packetbl/packetbl.sock\"' packetbl.h" 'stats socket in /run/packetbl'
no_ "grep -q '/tmp/' packetbl.h packetbl.c packetbl_getstat.c" 'no /tmp socket'
no_ "grep -Eq 'stat\\(.*\\) *== *ENOENT' packetbl.c" 'stat() result is not compared with ENOENT'
no_ "grep -Eq '\\(void \\*\\)&?pbl_callback|pthread_create\\([^;]*\\(void \\*\\)' packetbl.c" 'pthread start routine not cast'
yes_ "grep -q 'case .F.:' packetbl.c && grep -q -- '-F' README.md" '-F option implemented and documented'

# fail2ban (S3, D3)
no_ "grep -rqi 'iptables' tlania/ $UNIT $BODY" 'no iptables actions shipped'
no_ "ls tlania/ | grep -qi iptables" 'iptables-multiport RBL action file removed'
no_ "grep -q 'cat >> */etc/fail2ban/jail.local' $SPEC" 'no jail.local edits beyond removing the old block'
yes_ "grep -Fq \"sed -i '/^#START packetbl/,/^#END packetbl/d' /etc/fail2ban/jail.local\" $SPEC" '%post removes the old #START packetbl..#END packetbl block'
yes_ "grep -Fq '%{_sysconfdir}/fail2ban/jail.d/packetbl.conf' $SPEC" 'jail.d drop-in installed'
yes_ "grep -qx '\\[asterisk\\]' tlania/jail-packetbl.conf && grep -Fqx 'action = %(known/action)s' tlania/jail-packetbl.conf && grep -qx '  *tlaniarbl' tlania/jail-packetbl.conf" 'drop-in appends tlaniarbl to the known asterisk action'
no_ "grep -Eq '^(banaction|enabled|logpath|maxretry|bantime)' tlania/jail-packetbl.conf" 'drop-in does not replace the security jail settings'
no_ "grep -q wget tlania/tlaniarbl.conf" 'report action without wget'
yes_ "grep -q '^actionban = /usr/libexec/packetbl-rbl-report <ip> <failures> <url>\$' tlania/tlaniarbl.conf" 'report action through the validating helper'

# RBL apagado por defecto (Tlania T3.7, D12): sin consultas DNSBL ni reportes hasta que el
# administrador configure su lista
no_ "grep -Eq '^[[:space:]]*(blacklistbl|whitelistbl)[[:space:]]' etc/packetbl.conf" 'no DNSBL lookups by default (no active blacklistbl/whitelistbl)'
yes_ "grep -Eq '^[[:space:]]*#[[:space:]]*blacklistbl[[:space:]]' etc/packetbl.conf" 'packetbl.conf documents how to add a blacklistbl'
yes_ "grep -qx 'url =' tlania/tlaniarbl.conf" 'RBL reporting off by default (empty url)'
no_ "grep -rqi 'issabel\.guru' etc/ config tlania/ packetbl.sysconfig" 'no Issabel RBL in shipped configuration'
yes_ "grep -Fq '# BEGIN rbl-off' $SPEC && grep -Fq '# END rbl-off' $SPEC" '%post turns the old Issabel RBL off on upgrades'
no_ "grep -q 'no-check-certificate\\|--insecure\\| -k ' tlania/tlaniarbl.conf tlania/packetbl-rbl-report" 'TLS certificates verified'

# %post en un sistema actualizado: la línea activa del RBL de Issabel se comenta, la URL de
# reporte se vacía, el resto (otros RBL, otras claves) no cambia; dos veces = sin cambios
MIG=$(mktemp -d) || exit 1
sed -n '/# BEGIN rbl-off/,/# END rbl-off/p' "$SPEC" > "$MIG/mig.sh"
printf '<host>\n    blacklistbl   rbl.issabel%s\n    blacklistbl   zen.spamhaus.org\n    whitelist    10.0.0.0/8\n</host>\n' .guru > "$MIG/packetbl.conf"
printf '[Definition]\nactionban = x\n[Init]\nurl = https://rbl.issabel%s\n' .guru > "$MIG/tlaniarbl.conf"
cp "$MIG/packetbl.conf" "$MIG/own.conf"; sed -i 's/rbl\.issabel\.guru/rbl.example.net/' "$MIG/own.conf"
for i in 1 2; do PBL_CONF="$MIG/packetbl.conf" RBL_ACTION="$MIG/tlaniarbl.conf" sh "$MIG/mig.sh"; done
PBL_CONF="$MIG/own.conf" RBL_ACTION="$MIG/none.conf" sh "$MIG/mig.sh"
OFF=$(printf '    #blacklistbl   rbl.issabel%s  # Issabel RBL, off (Tlania)' .guru)
yes_ "grep -qxF '$OFF' $MIG/packetbl.conf && grep -qx '    blacklistbl   zen.spamhaus.org' $MIG/packetbl.conf && [ \$(grep -c blacklistbl $MIG/packetbl.conf) = 2 ]" 'upgrade: Issabel RBL lookup commented once, other RBL kept'
yes_ "grep -qx 'url =' $MIG/tlaniarbl.conf && grep -qx 'actionban = x' $MIG/tlaniarbl.conf" 'upgrade: Issabel RBL report url emptied, rest kept'
yes_ "grep -qx '    blacklistbl   rbl.example.net' $MIG/own.conf && [ ! -e $MIG/none.conf ]" 'upgrade: an own RBL is kept, missing files are not created'
rm -rf "$MIG"

# D5: ruta de actualización desde el paquete con el nombre anterior
yes_ "grep -Eqx 'Obsoletes:[[:space:]]*issabel-packetbl < %\{version\}-%\{release\}' $SPEC" 'Obsoletes issabel-packetbl < %{version}-%{release}'
yes_ "grep -Eqx 'Provides:[[:space:]]*issabel-packetbl = %\{version\}-%\{release\}' $SPEC" 'Provides issabel-packetbl = %{version}-%{release}'
yes_ "grep -Eqx 'Release:[[:space:]]*8%\{\?dist\}' $SPEC" 'Release 8'
yes_ "grep -Eq '^\* Sat Nov 21 2026 .* - 1\.0-8$' $SPEC && grep -Eqx -- '- Renamed from [a-z]+-packetbl; part of Tlania 0\.1\.0 alpha\.' $SPEC" 'rename changelog entry 1.0-8'

exit $fail
