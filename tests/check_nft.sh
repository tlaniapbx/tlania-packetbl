#!/bin/sh
# Copyright (C) 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
#
# SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
# SPDX-License-Identifier: GPL-3.0-or-later
# Verificaciones de tlania/packetbl.nft: texto estático y, cuando nft y unshare están
# disponibles, una carga real en un namespace de red privado (unshare -rn), junto a
# una tabla mínima del firewall de Tlania, dos veces (idempotente), el conjunto de reglas que fwconfig
# carga cuando el firewall está deshabilitado (fixture-security-flush.nft: no debe
# fallar mientras la cadena de packetbl referencia el conjunto de lista blanca), y luego el
# borrado de ExecStopPost de packetbl.service.

cd "$(dirname "$0")" || exit 1
NFT_FILE=../tlania/packetbl.nft
fail=0
ok() { echo "ok - $1"; }
ko() { echo "not ok - $1"; fail=1; }
has() { grep -qxF -- "$1" "$NFT_FILE" && ok "$2" || ko "$2"; }

[ -f "$NFT_FILE" ] || { echo "not ok - $NFT_FILE missing"; exit 1; }

has 'add table inet tlania' 'table inet tlania (add, never delete)'
has 'add set inet tlania whitelist_v4 { type ipv4_addr; flags interval; auto-merge; }' 'whitelist_v4 has the exact fwconfig definition'
has 'add chain inet tlania packetbl { type filter hook input priority filter + 10; policy accept; }' 'own base chain after the Tlania input chain, policy accept'
has 'flush chain inet tlania packetbl' 'chain flushed before its rules (idempotent)'
has 'add rule inet tlania packetbl ip saddr @whitelist_v4 return' 'Tlania whitelist is never queued'
has 'add rule inet tlania packetbl meta nfproto ipv4 meta l4proto { udp, tcp } th dport { 5060, 5061, 5066, 5067 } ct state new queue num 1 bypass' 'IPv4 new SIP queued with bypass (fails open)'

# Nada que toque objetos propiedad de fwconfig
if grep -v '^#' "$NFT_FILE" | grep -Eq '(delete|flush) (table|set)|flush chain inet tlania (input|forward|output|tlania_|geoip)|(add|insert) rule inet tlania (input|tlania_input)'; then
    ko 'does not delete/flush/extend Tlania firewall objects'
else
    ok 'does not delete/flush/extend Tlania firewall objects'
fi
if grep -v '^#' "$NFT_FILE" | grep -q 'queue' && ! grep -v '^#' "$NFT_FILE" | grep 'queue' | grep -q 'bypass'; then
    ko 'every queue statement has bypass'
else
    ok 'every queue statement has bypass'
fi

if ! command -v nft >/dev/null 2>&1 || ! command -v unshare >/dev/null 2>&1; then
    echo "skip - nft or unshare not available, live load not checked"
    exit $fail
fi
if ! unshare -rn true 2>/dev/null; then
    echo "skip - unprivileged network namespaces not available"
    exit $fail
fi

out=$(unshare -rn sh -c '
    set -e
    nft -f fixture-security.nft
    before=$(nft list chain inet tlania input; nft list set inet tlania whitelist_v4)
    nft -c -f '"$NFT_FILE"'
    nft -f '"$NFT_FILE"'
    nft -f '"$NFT_FILE"'
    after=$(nft list chain inet tlania input; nft list set inet tlania whitelist_v4)
    [ "$before" = "$after" ] || { echo "TLANIA-CHANGED"; exit 1; }
    echo "RULES=$(nft list chain inet tlania packetbl | grep -c "queue\|return")"
    nft list chain inet tlania packetbl | grep -q "queue flags bypass to 1\|queue to 1 bypass\|queue num 1 bypass" && echo QUEUE-BYPASS
    # Firewall deshabilitado desde la GUI (fwconfig flush) mientras packetbl se ejecuta
    nft -f fixture-security-flush.nft && echo FLUSH-OK
    echo "AFTER-FLUSH=$(nft list chain inet tlania packetbl | grep -c "queue\|return")"
    nft delete chain inet tlania packetbl
    nft list table inet tlania | grep -q "chain packetbl" && echo STILL-THERE
    nft list set inet tlania whitelist_v4 >/dev/null && echo TABLE-KEPT
    # Sin la tabla de Tlania el archivo crea lo que necesita
    nft delete table inet tlania
    nft -f '"$NFT_FILE"'
    echo STANDALONE-OK
' 2>&1)
rc=$?
echo "$out" | sed 's/^/# /'
[ $rc -eq 0 ] && ok 'loads next to the Tlania table, twice, Tlania chain/set unchanged' || ko 'live load'
echo "$out" | grep -q '^RULES=3$' && ok 'chain holds the 3 rules once after two loads' || ko 'rules not duplicated'
echo "$out" | grep -q '^QUEUE-BYPASS$' && ok 'queue rule keeps bypass' || ko 'queue rule keeps bypass'
echo "$out" | grep -q '^FLUSH-OK$' && ok 'fwconfig flush (firewall disabled) loads while the packetbl chain uses whitelist_v4' || ko 'fwconfig flush loads next to packetbl'
echo "$out" | grep -q '^AFTER-FLUSH=3$' && ok 'packetbl chain keeps its 3 rules after the fwconfig flush' || ko 'packetbl chain kept after the fwconfig flush'
echo "$out" | grep -q '^STILL-THERE$' && ko 'ExecStopPost deletes the chain' || ok 'ExecStopPost deletes the chain'
echo "$out" | grep -q '^TABLE-KEPT$' && ok 'deleting the chain keeps the Tlania table' || ko 'deleting the chain keeps the Tlania table'
echo "$out" | grep -q '^STANDALONE-OK$' && ok 'loads without the Tlania table' || ko 'loads without the Tlania table'

exit $fail
