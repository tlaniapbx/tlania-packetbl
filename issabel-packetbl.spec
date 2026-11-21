%define modname packetbl

Summary: Packet Blacklist
Name: issabel-packetbl
Version: 1.0
Release: 7.1%{?dist}
License: GPL-2.0-or-later
Url: https://github.com/tlaniapbx/tlania-distro
Source0: issabel-%{modname}-%{version}.tar.gz

# EL10: libnetfilter_queue-devel y dotconf-devel vienen de CRB/EPEL
BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  pkgconfig
BuildRequires:  systemd-rpm-macros
BuildRequires:  dotconf-devel
BuildRequires:  libnetfilter_queue-devel
BuildRequires:  libnfnetlink-devel
BuildRequires:  ldns-devel

Requires:       nftables
Requires:       issabel-security
Requires:       fail2ban-server >= 1.1
Requires:       curl
Requires:       kmod
%{?systemd_requires}

%description
Packetbl checks the source address of new SIP connections against DNS
block lists. The kernel hands the packets to it through NFQUEUE from a
chain of the Issabel nftables table (inet issabel), after the Issabel
firewall rules; when packetbl is not running the packets are accepted.

%prep
%setup -n %{name}-%{version}

%build
%configure --with-cache --with-stats
%make_build

%check
make check

%install
%make_install
install -D -m 0644 packetbl.service %{buildroot}%{_unitdir}/packetbl.service
install -D -m 0644 packetbl.sysconfig %{buildroot}%{_sysconfdir}/sysconfig/packetbl
install -D -m 0644 issabel/packetbl.nft %{buildroot}%{_datadir}/packetbl/packetbl.nft
install -D -m 0755 issabel/packetbl-rbl-report %{buildroot}%{_libexecdir}/packetbl-rbl-report
install -D -m 0644 issabel/issabelrbl.conf %{buildroot}%{_sysconfdir}/fail2ban/action.d/issabelrbl.conf
install -D -m 0644 issabel/jail-packetbl.conf %{buildroot}%{_sysconfdir}/fail2ban/jail.d/packetbl.conf

%post
%systemd_post packetbl.service
# El paquete el8 agregaba un bloque [asterisk] con acciones iptables a
# jail.local; el jail ahora pertenece a issabel-security (jail.d/issabel.conf)
# y la acción de reporte viene de jail.d/packetbl.conf.
if [ -f /etc/fail2ban/jail.local ] \
    && grep -q '^#START packetbl' /etc/fail2ban/jail.local \
    && grep -q '^#END packetbl' /etc/fail2ban/jail.local ; then
    sed -i '/^#START packetbl/,/^#END packetbl/d' /etc/fail2ban/jail.local
fi
# BEGIN rbl-off
# Tlania T3.7: el RBL de Issabel queda apagado también en sistemas actualizados
# (archivos %config modificados que rpm no reemplaza): se comenta su consulta DNSBL
# y se vacía su URL de reporte; los RBL propios no se tocan.
PBL_CONF=${PBL_CONF:-/etc/packetbl/packetbl.conf}
RBL_ACTION=${RBL_ACTION:-/etc/fail2ban/action.d/issabelrbl.conf}
if [ -f "$PBL_CONF" ] ; then
    sed -i 's|^\([[:space:]]*\)\(blacklistbl[[:space:]][[:space:]]*rbl\.issabel\.guru\)[[:space:]]*$|\1#\2  # Issabel RBL, off (Tlania)|' "$PBL_CONF"
fi
if [ -f "$RBL_ACTION" ] ; then
    sed -i 's|^url[[:space:]]*=[[:space:]]*https://rbl\.issabel\.guru/*[[:space:]]*$|url =|' "$RBL_ACTION"
fi
# END rbl-off
# La unidad ejecuta packetbl en primer plano (-F): sin archivo PID.
if [ -f /etc/sysconfig/packetbl ] ; then
    sed -i 's|[[:space:]]*-p[[:space:]]*/var/run/packetbl\.pid||' /etc/sysconfig/packetbl
fi
if systemctl -q is-active fail2ban.service 2>/dev/null ; then
    fail2ban-client reload >/dev/null 2>&1 || :
fi

%preun
# Tlania bridge (T7.2): skip the uninstall actions while tlania-migrate-from-issabel --prepare
# marks the move to the tlania-* package that obsoletes this one (it keeps this state)
[ -e /var/lib/tlania/migrating ] && exit 0
%systemd_preun packetbl.service

%postun
%systemd_postun_with_restart packetbl.service
if [ $1 -eq 0 ] && systemctl -q is-active fail2ban.service 2>/dev/null ; then
    fail2ban-client reload >/dev/null 2>&1 || :
fi

%files
%license LICENSE
%doc README.md ChangeLog
%dir %{_sysconfdir}/packetbl
%config(noreplace) %{_sysconfdir}/packetbl/packetbl.conf
%config(noreplace) %{_sysconfdir}/sysconfig/packetbl
%{_unitdir}/packetbl.service
%{_bindir}/packetbl
%{_bindir}/packetbl_getstat
%{_libexecdir}/packetbl-rbl-report
%dir %{_datadir}/packetbl
%{_datadir}/packetbl/packetbl.nft
%config(noreplace) %{_sysconfdir}/fail2ban/action.d/issabelrbl.conf
%config(noreplace) %{_sysconfdir}/fail2ban/jail.d/packetbl.conf

%changelog
* Sat Nov 21 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 1.0-7.1
- Bridge release before the move to Tlania 0.1.0 alpha: while
  /var/lib/tlania/migrating exists (tlania-migrate-from-issabel --prepare)
  %%preun keeps packetbl.service enabled
  when the tlania-* package obsoletes this one. A plain erase still cleans up.

* Sat Nov 21 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 1.0-7
- RBL off by default: packetbl.conf ships no blacklistbl zone (no DNSBL
  lookups) and the issabelrbl report action has an empty url (nothing is
  reported); both are set by the administrator. %post comments out the
  Issabel RBL (rbl.issabel.guru) and empties its report url on upgraded
  systems; own RBLs are kept.
- License tag in SPDX form (GPL-2.0-or-later), matching the license texts and source headers (license text file added).

* Wed Nov 18 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 1.0-6
- SIGPIPE ignored: a statistics client closing its socket early no longer
  kills the daemon.
- packetbl-rbl-report: one retry, 20 s per attempt (at most 45 s), inside
  the fail2ban action timeout when the RBL is unreachable.

* Mon Nov 16 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 1.0-5
- packetbl-rbl-report: never report private, loopback, link-local or
  shared (CGNAT) addresses to the public RBL.

* Mon Nov 16 2026 Evert Daniel Romero Garrido <taniapbx@gmail.com> - 1.0-4
- AlmaLinux 10: build without the bundled libpool, libraries found with
  pkg-config, systemd unit in /usr/lib/systemd/system (Type=simple, -F)
- nftables: own chain "packetbl" in table inet issabel after the Issabel
  firewall, queue with bypass (fails open); iptables action removed
- fail2ban: issabelrbl report action added to the asterisk jail through
  jail.d/packetbl.conf (curl over https, validated arguments); the old
  jail.local block is removed
- Threadmax enforced, statistics socket in /run/packetbl, IPv4 guard,
  bounded packet parsing, correct address order in the logs
