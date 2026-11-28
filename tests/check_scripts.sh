#!/bin/sh
# Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
#
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-3.0-or-later
# Sintaxis de shell de los scripts distribuidos y validación de argumentos de
# packetbl-rbl-report (curl reemplazado por un stub que imprime su argv).

cd "$(dirname "$0")/.." || exit 1
REPORT=tlania/packetbl-rbl-report
fail=0
ok() { echo "ok - $1"; }
ko() { echo "not ok - $1"; fail=1; }

bash -n "$REPORT" && ok 'bash -n packetbl-rbl-report' || ko 'bash -n packetbl-rbl-report'
for s in tests/check_nft.sh tests/check_scripts.sh; do
    sh -n "$s" && ok "sh -n $s" || ko "sh -n $s"
done

stub=$(mktemp -d) || exit 1
trap 'rm -rf "$stub"' EXIT
cat > "$stub/curl" <<'STUB'
#!/bin/sh
for a in "$@"; do printf '%s\n' "$a"; done
STUB
chmod 755 "$stub/curl"

run() { PATH="$stub:$PATH" bash "$REPORT" "$@" 2>/dev/null; }

# Tlania T3.7: sin URL (el valor por defecto de la acción) no se informa nada
for noarg in '' 'none'; do
    if [ "$noarg" = none ]; then out=$(run 203.0.113.7 5); else out=$(run 203.0.113.7 5 ''); fi
    [ $? -eq 0 ] && [ -z "$out" ] && ok "reporting off without a URL ($noarg)" || ko "reporting off without a URL ($noarg)"
done
out=$(run 203.0.113.7 5 https://rbl.example.net)
if [ $? -eq 0 ] && echo "$out" | grep -qx 'ip=203.0.113.7' && echo "$out" | grep -qx 'count=5' \
    && echo "$out" | grep -qx 'https://rbl.example.net/report/' && echo "$out" | grep -qx -- '--get' \
    && echo "$out" | grep -qx '=https'; then
    ok 'IPv4 report: GET https://rbl.example.net/report/ ip= count='
else
    ko 'IPv4 report'
fi
# curl debe rendirse antes del tiempo de espera de la acción de fail2ban (60 s por defecto) cuando
# el RBL es inalcanzable: (reintentos + 1) x max-time + reintentos x retry-delay
out=$(run 203.0.113.7 5 https://rbl.example.net)
argval() { echo "$out" | grep -A1 -x -- "$1" | tail -n 1; }
m=$(argval --max-time); r=$(argval --retry); d=$(argval --retry-delay)
case "$m$r$d" in
    *[!0-9]*|'') ko "curl --max-time/--retry/--retry-delay are plain numbers ($m/$r/$d)" ;;
    *) worst=$(( (r + 1) * m + r * d ))
       [ "$worst" -lt 60 ] && ok "curl gives up within the fail2ban action timeout (worst case ${worst}s < 60s)" \
           || ko "curl gives up within the fail2ban action timeout (worst case ${worst}s)" ;;
esac
out=$(run 2001:db8::7 3 https://rbl.example.org/)
[ $? -eq 0 ] && echo "$out" | grep -qx 'ip=2001:db8::7' && echo "$out" | grep -qx 'https://rbl.example.org/report/' \
    && ok 'IPv6 report and url parameter' || ko 'IPv6 report and url parameter'

for priv in 10.1.2.3 172.16.0.1 172.31.255.255 192.168.1.1 127.0.0.1 169.254.1.1 100.64.0.1 0.0.0.0 ::1 :: fe80::1 FE80::abcd fd00::1 fc00::2; do
    out=$(run "$priv" 5 https://rbl.example.net)
    [ $? -eq 0 ] && [ -z "$out" ] && ok "does not report non-global '$priv'" || ko "does not report non-global '$priv'"
done
out=$(run 172.32.0.1 5 https://rbl.example.net)
[ $? -eq 0 ] && echo "$out" | grep -qx 'ip=172.32.0.1' && ok 'reports 172.32.0.1 (outside 172.16/12)' || ko 'reports 172.32.0.1'

for bad in '1.2.3.4;id' '1.2.3.4 -o /tmp/x' '$(id)' '256.1.1.1' '' '1.2.3' '--config=/etc/passwd' 'a:b:c:z'; do
    run "$bad" 5 https://rbl.example.net >/dev/null
    [ $? -eq 2 ] && ok "refuses ip '$bad'" || ko "refuses ip '$bad'"
done
for bad in '5;id' '-1' '' '1e3' '1234567890'; do
    run 203.0.113.7 "$bad" https://rbl.example.net >/dev/null
    [ $? -eq 2 ] && ok "refuses count '$bad'" || ko "refuses count '$bad'"
done
for bad in 'http://rbl.example.net' 'file:///etc/passwd' 'https://x/$(id)' 'https://a b'; do
    run 203.0.113.7 5 "$bad" >/dev/null
    [ $? -eq 2 ] && ok "refuses url '$bad'" || ko "refuses url '$bad'"
done

exit $fail
