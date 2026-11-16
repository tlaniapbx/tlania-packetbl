# [PacketBL](https://www.issabel.org)
This software is a fork from Zevenet version of the original Packetbl software developen by Russell Miller.

The goal of this program is to connect netfilter with user space to check if a origin IP is malicious using  
a DNS server as a realtime database.  Packetbl uses netfilter-queue feature to receive a packet from netfilter 
to user space.

Packetbl will reject or will drop a connection if a DNS server resolves the queried client IP. So the DNS 
server will be used as a service of dynamic black lists. Those black lists are supported by specialist 
security providers, you can find some of them here: https://en.wikipedia.org/wiki/Comparison_of_DNS_blacklists

Our exclusive VoIP blacklist is:

- rbl.issabel.guru

# RBL
RBL or DNSBL is a tech that does DNS queries about a source IP to determinate if the IP is blacklisted. If the source IP is resolved by a remote DNS serve, the malicious packet can be dropped, rejected or logged to mitigate a cyber-attack.
RBL technology is typically used to mitigate email threats as spam or phishing. But it is useful for another services as FTP, SIP, SSH, web...


# New features
- Multi-thread, Packetbl will create a thread for each checking packet.
- Direct DNS queries, Packetbl can use a determinate DNS server to resolve a specific domain.
- Fail-over, This option is available since Linux 3.6 and allows to accept packet instead of dropping them when the netfilter queue is full.
- Queuesize, this parameter allows to set Netfilter queue size.
- Select a config file, it is possible to choose a packetbl config file with the "-f" command line option.



# Issabel 5 on AlmaLinux 10 (nftables)

## How packets reach packetbl
`packetbl.service` loads `/usr/share/packetbl/packetbl.nft` before starting the
daemon. It adds a base chain `packetbl` to the Issabel firewall table
`inet issabel` (owned by issabel-security):

    chain packetbl {
        type filter hook input priority filter + 10; policy accept;
        iif "lo" return
        ip saddr @whitelist_v4 return
        meta nfproto ipv4 meta l4proto { udp, tcp } th dport { 5060, 5061, 5066, 5067 } ct state new queue num 1 bypass
    }

- The chain runs after the Issabel input chain (priority filter), so the
  firewall rules, the fail2ban bans and the whitelist always apply first; a
  packetbl ACCEPT cannot let in a packet the firewall drops.
- `bypass`: when packetbl is not running, queued packets are accepted (fail
  open). The kernel queue is also configured fail-open when it is full, and
  packets above `Threadmax` worker threads are accepted.
- The service deletes the chain when it stops (`ExecStopPost`). The firewall
  only flushes and deletes its own chains, so a firewall reload keeps it.
- The queue number in the file (1) must match `Queueno` in
  `/etc/packetbl/packetbl.conf`.
- IPv4 only: IPv6 traffic is not queued, and an IPv6 packet that reaches the
  daemon is accepted without any lookup.

## Command line
    packetbl [-f config] [-p pidfile] [-q] [-F] [-d level] [-V] [-h]

`-F` keeps packetbl in the foreground (the unit runs it with `Type=simple`);
`-d` also stays in the foreground and prints debug output. Extra options go in
`OPTIONS` of `/etc/sysconfig/packetbl`.

## Statistics
`packetbl_getstat` reads `/run/packetbl/packetbl.sock` (the unit creates
`/run/packetbl` with `RuntimeDirectory=packetbl`; root only).

## fail2ban
The `asterisk` jail belongs to issabel-security (`jail.d/issabel.conf`, ban
action `nftables-issabel`). `jail.d/packetbl.conf` appends the `issabelrbl`
action to it with `action = %(known/action)s` + `issabelrbl`, so the ban stays
as defined by issabel-security and the banned address is also reported to the
Issabel RBL by `/usr/libexec/packetbl-rbl-report` (curl, https only, validated
arguments). The old `#START packetbl` block of `jail.local` is removed on
install.

## Build and tests
Build requirements (EL10, CRB and EPEL enabled): gcc, make, pkgconf,
dotconf-devel, libnetfilter_queue-devel, libnfnetlink-devel, ldns-devel.
`configure` is generated from `configure.in` with `autoconf` (no automake).

    ./configure --with-cache --with-stats && make && make check

`make check` runs `tests/`: the C unit tests of `pbl_core.c` (packet parsing,
IPv4 guard, CIDR lists, log and DNS names, Threadmax accounting), static
checks of the nft file (and a real load with `unshare -rn nft -f` when
available), of the spec and unit, and of `packetbl-rbl-report`.
