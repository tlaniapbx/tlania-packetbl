#!/bin/bash
# Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
#
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-3.0-or-later
# shellcheck disable=SC2016,SC2034  # check() evalúa el texto de su condición más tarde, con eval (ahí se leen las variables)
# Verificaciones de empaquetado de tlania-packetbl (adaptación de check_spec.sh): el .deb construido leído
# con dpkg-deb (campos de control, contenido, conffiles, scripts de mantenedor, endurecimiento; sin
# analizar el spec) más comprobaciones estáticas de la unidad, el archivo de opciones, los archivos de fail2ban y los
# archivos de construcción.
# Paquetes: $TLANIA_DEB_DIR (exportado por .github/ci/deb13.sh). Falla, nunca omite, cuando no está definido.
# Requiere: dpkg-dev, shellcheck, binutils (readelf/nm).
set -u
top=$(cd "$(dirname "$0")/.." && pwd)
cd "$top" || exit 1
UNIT=packetbl.service
pass=0; fail=0
ok()  { pass=$((pass + 1)); echo "PASS: $*"; }
bad() { fail=$((fail + 1)); echo "FAIL: $*"; }
check() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
finish() { echo "tests: pass=$pass fail=$fail"; [ "$fail" -eq 0 ]; exit $?; }

# --- archivos de construcción ---
check "no libpool in the build or the code" '! grep -Eq "libpool|pool_new|pool_free|pool_t" configure.in configure Makefile.in packetbl.c pbl_core.c'
check "configure.in finds libnetfilter_queue and ldns with pkg-config" 'grep -q pkg-config configure.in && grep -q libnetfilter_queue configure.in && grep -q ldns configure.in'
check "configure regenerated from configure.in" 'grep -q PBL_PKG configure.in && grep -q NFQ_CFLAGS configure && grep -q LDNS_LIBS configure'
check "configure does not query rpm" '! grep -q "rpm -q" configure'
check "Makefile.in has no hard-coded include paths" '! grep -q -- "-I */usr/include" Makefile.in'
for bd in libdotconf-dev libldns-dev libnetfilter-queue-dev libnfnetlink-dev pkgconf; do
    check "Build-Depends $bd" 'grep -Eq "^ *(Build-Depends: *)?$bd,?\$" debian/control'
done
check "debian/rules: configure --with-cache --with-stats" 'grep -q -- "--with-cache --with-stats" debian/rules'
check "debian/rules: make check in dh_auto_test (old %check)" 'sed -n "/^override_dh_auto_test:/,/^endif/p" debian/rules | grep -q "MAKE) check"'
check "make check does not run the .deb checks" '! grep -v "^#" tests/Makefile | grep -q check_deb'

# --- unidad de systemd y archivo de opciones ---
check "Type=simple with -F (foreground)" 'grep -qx "Type=simple" $UNIT && grep -q "^ExecStart=/usr/bin/packetbl -F " $UNIT'
check "RuntimeDirectory=packetbl" 'grep -qx "RuntimeDirectory=packetbl" $UNIT'
check "After=tlania-firewall.service network-online.target" 'grep -q "^After=.*tlania-firewall.service" $UNIT && grep -q "^After=.*network-online.target" $UNIT'
check "ExecStartPre loads the chain file" 'grep -qx "ExecStartPre=/usr/sbin/nft -f /usr/share/packetbl/packetbl.nft" $UNIT'
check "ExecStopPost deletes the chain, errors ignored" 'grep -qx "ExecStopPost=-/usr/sbin/nft delete chain inet tlania packetbl" $UNIT'
check "no PID file in the unit or the options file" '! grep -Eq "PIDFile|-p */var/run" $UNIT packetbl.sysconfig'
check "EnvironmentFile=-/etc/default/packetbl" 'grep -qx "EnvironmentFile=-/etc/default/packetbl" $UNIT'
check "no /etc/sysconfig path in the unit" '! grep -q /etc/sysconfig $UNIT'
check "ExecStart takes OPTIONS from the options file" 'grep -q "^ExecStart=/usr/bin/packetbl -F \$OPTIONS\$" $UNIT && grep -q "^OPTIONS=" packetbl.sysconfig'

# --- socket de estadísticas y correcciones en C ---
check "stats socket in /run/packetbl" 'grep -q "\"/run/packetbl/packetbl.sock\"" packetbl.h'
check "no /tmp socket" '! grep -q /tmp/ packetbl.h packetbl.c packetbl_getstat.c'
check "-F option implemented and documented" 'grep -q "case .F.:" packetbl.c && grep -q -- -F README.md'

# --- fail2ban y RBL desactivado de forma predeterminada ---
check "no iptables actions shipped" '! grep -rqi iptables tlania/ $UNIT debian/'
check "drop-in appends tlaniarbl to the known asterisk action" 'grep -qx "\[asterisk\]" tlania/jail-packetbl.conf && grep -Fqx "action = %(known/action)s" tlania/jail-packetbl.conf && grep -qx "  *tlaniarbl" tlania/jail-packetbl.conf'
check "drop-in does not replace the security jail settings" '! grep -Eq "^(banaction|enabled|logpath|maxretry|bantime)" tlania/jail-packetbl.conf'
check "report action through the validating helper, inert once the helper is removed" 'grep -q "^actionban = if \[ -x /usr/libexec/packetbl-rbl-report \]; then /usr/libexec/packetbl-rbl-report <ip> <failures> <url>; fi\$" tlania/tlaniarbl.conf'
check "no DNSBL lookups by default" '! grep -Eq "^[[:space:]]*(blacklistbl|whitelistbl)[[:space:]]" etc/packetbl.conf'
check "packetbl.conf documents how to add a blacklistbl" 'grep -Eq "^[[:space:]]*#[[:space:]]*blacklistbl[[:space:]]" etc/packetbl.conf'
check "RBL reporting off by default (empty url)" 'grep -qx "url =" tlania/tlaniarbl.conf'
check "no Issabel RBL in shipped configuration" '! grep -rqi "issabel\.guru" etc/ config tlania/ packetbl.sysconfig'
check "TLS certificates verified" '! grep -q "no-check-certificate\|--insecure\| -k " tlania/tlaniarbl.conf tlania/packetbl-rbl-report'

# --- el paquete construido ---
P=tlania-packetbl
[ -n "${TLANIA_DEB_DIR:-}" ] || { bad "TLANIA_DEB_DIR names the directory of the built packages"; finish; }
ver=$(dpkg-parsechangelog -l debian/changelog -S Version 2>/dev/null)
deb=$TLANIA_DEB_DIR/${P}_${ver}_amd64.deb
[ -n "$ver" ] && [ -f "$deb" ] || { bad "built package ${P}_${ver}_amd64.deb in $TLANIA_DEB_DIR"; finish; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
dpkg-deb -c "$deb" | awk '{ print $1, $2, $6 }' | sed 's| \./| /|; s|/$||' > "$T/list"
dpkg-deb -e "$deb" "$T/ctl"
dpkg-deb -x "$deb" "$T/root"
has()   { awk '{ print $3 }' "$T/list" | grep -qx "$1"; }
mode()  { awk -v p="$1" '$3 == p { print $1 }' "$T/list"; }
field() { dpkg-deb -f "$deb" "$1"; }
dep=$(field Depends)
deps() { tr ',' '\n' <<<"$dep" | sed 's/^ *//; s/ .*//'; }

# campos de control
check "version continues the RPM line (1.0-8 -> 1.0.9 or later)" 'dpkg --compare-versions "$ver" ge 1.0.9'
check "changelog distribution trixie" '[ "$(dpkg-parsechangelog -l debian/changelog -S Distribution)" = trixie ]'
check "source format 3.0 (native)" '[ "$(cat debian/source/format)" = "3.0 (native)" ]'
check "Architecture: amd64" '[ "$(field Architecture)" = amd64 ]'
for p in nftables tlania-security fail2ban curl kmod; do
    check "Depends names $p" 'deps | grep -qx "$p"'
done
check "Depends tlania-security at its first .deb version" 'grep -q "tlania-security (>= 5.0.0.21)" <<<"$dep"'
check "R3: no Provides/Replaces/Breaks/Conflicts" '[ -z "$(for f in Provides Replaces Breaks Conflicts; do field $f; done)" ]'
check "R3: no relation names issabel or elastix" '! { field Depends; field Recommends; field Suggests; } | grep -qiE "issabel|elastix"'

# contenido y conffiles
for f in /usr/bin/packetbl /usr/bin/packetbl_getstat /usr/libexec/packetbl-rbl-report; do
    check "$f shipped 0755" '[ "$(mode $f)" = "-rwxr-xr-x" ]'
done
check "unit in /usr/lib/systemd/system" 'has /usr/lib/systemd/system/packetbl.service'
check "chain file where the unit reads it" 'has /usr/share/packetbl/packetbl.nft'
for c in /etc/packetbl/packetbl.conf /etc/default/packetbl /etc/fail2ban/action.d/tlaniarbl.conf /etc/fail2ban/jail.d/packetbl.conf; do
    check "conffile $c" 'grep -qx "$c" "$T/ctl/conffiles"'
done
check "no /etc/sysconfig" '! grep -q /etc/sysconfig "$T/list"'
check "shipped packetbl.conf has no active DNSBL" '! grep -Eq "^[[:space:]]*(blacklistbl|whitelistbl)[[:space:]]" "$T/root/etc/packetbl/packetbl.conf"'
check "R9: nothing under /usr/local, /tftpboot or /etc/init.d" '! awk "{print \$3}" "$T/list" | grep -qE "^/(usr/local|tftpboot|etc/init\.d)(/|$)"'
check "every file root:root in the archive (R7)" '! awk "\$2 != \"root/root\"" "$T/list" | grep -q .'

# scripts de mantenedor
for s in postinst prerm postrm; do
    [ -f "$T/ctl/$s" ] || continue
    check "$s: shellcheck -s sh clean" 'shellcheck -s sh "$T/ctl/$s"'
    check "$s: set -e" 'grep -qx "set -e" "$T/ctl/$s"'
    check "$s: never edits jail.local or another package file (R6)" '! grep -Eq "jail\.local|sed -i" "$T/ctl/$s"'
done
check "postinst: packetbl.service enabled and started by dh_installsystemd" 'grep -q "packetbl.service" "$T/ctl/postinst" && grep -q "deb-systemd-invoke" "$T/ctl/postinst"'
check "postinst: fail2ban reloaded through deb-systemd-invoke" 'grep -q "deb-systemd-invoke try-reload-or-restart fail2ban.service" "$T/ctl/postinst"'
check "postrm: fail2ban reloaded on remove, guarded (R4)" 'grep -q "command -v deb-systemd-invoke" "$T/ctl/postrm"'
check "no hand-written systemctl enable (R8)" '! grep -q "systemctl enable" "$T/ctl/postinst"'

# endurecimiento (dpkg-buildflags hardening=+all) y línea base x86-64
for b in /usr/bin/packetbl /usr/bin/packetbl_getstat; do
    check "$b: PIE" 'readelf -h "$T/root$b" | grep -q "Type:.*DYN"'
    check "$b: full RELRO (BIND_NOW)" 'readelf -d "$T/root$b" | grep -Eq "BIND_NOW|FLAGS_1.*NOW"'
done
check "packetbl: stack protector" 'nm -D "$T/root/usr/bin/packetbl" | grep -q __stack_chk_fail'
check "packetbl: linked with libnetfilter_queue and libldns" 'readelf -d "$T/root/usr/bin/packetbl" | grep -q "NEEDED.*libnetfilter_queue" && readelf -d "$T/root/usr/bin/packetbl" | grep -q "NEEDED.*libldns"'
check "build log: no -march=native" '[ ! -f "$TLANIA_DEB_DIR/build.log" ] || ! grep -q -- "-march=native" "$TLANIA_DEB_DIR/build.log"'
finish
