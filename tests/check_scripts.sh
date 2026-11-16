#!/bin/sh
# Shell syntax of the shipped scripts and argument validation of
# packetbl-rbl-report (curl replaced by a stub that prints its argv).

cd "$(dirname "$0")/.." || exit 1
REPORT=issabel/packetbl-rbl-report
fail=0
ok() { echo "ok - $1"; }
ko() { echo "not ok - $1"; fail=1; }

bash -n "$REPORT" && ok 'bash -n packetbl-rbl-report' || ko 'bash -n packetbl-rbl-report'
for s in tests/check_nft.sh tests/check_spec.sh tests/check_scripts.sh; do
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

out=$(run 203.0.113.7 5)
if [ $? -eq 0 ] && echo "$out" | grep -qx 'ip=203.0.113.7' && echo "$out" | grep -qx 'count=5' \
    && echo "$out" | grep -qx 'https://rbl.issabel.guru/report/' && echo "$out" | grep -qx -- '--get' \
    && echo "$out" | grep -qx '=https'; then
    ok 'IPv4 report: GET https://rbl.issabel.guru/report/ ip= count='
else
    ko 'IPv4 report'
fi
out=$(run 2001:db8::7 3 https://rbl.example.org/)
[ $? -eq 0 ] && echo "$out" | grep -qx 'ip=2001:db8::7' && echo "$out" | grep -qx 'https://rbl.example.org/report/' \
    && ok 'IPv6 report and url parameter' || ko 'IPv6 report and url parameter'

for bad in '1.2.3.4;id' '1.2.3.4 -o /tmp/x' '$(id)' '256.1.1.1' '' '1.2.3' '--config=/etc/passwd' 'a:b:c:z'; do
    run "$bad" 5 >/dev/null
    [ $? -eq 2 ] && ok "refuses ip '$bad'" || ko "refuses ip '$bad'"
done
for bad in '5;id' '-1' '' '1e3' '1234567890'; do
    run 203.0.113.7 "$bad" >/dev/null
    [ $? -eq 2 ] && ok "refuses count '$bad'" || ko "refuses count '$bad'"
done
for bad in 'http://rbl.issabel.guru' 'file:///etc/passwd' 'https://x/$(id)' 'https://a b'; do
    run 203.0.113.7 5 "$bad" >/dev/null
    [ $? -eq 2 ] && ok "refuses url '$bad'" || ko "refuses url '$bad'"
done

exit $fail
