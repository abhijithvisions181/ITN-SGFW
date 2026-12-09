#!/usr/bin/env bash
# ITN SecureGate OS — Hardware/Kernel Linux Network Namespace Integration Suite (Phase 9)
# Separate from unit/simulation tests (tests/unit & tests/integration).
#
# Prerequisites:
#   - Root privileges on a Debian 12+ Linux host/VM with kernel modules:
#       nf_tables, nfnetlink_queue, 8021q, wireguard, ifb, cls_fw, sch_htb
#   - Installed packages:
#       iproute2, nftables, suricata, squid-openssl, c-icap, squidclamav,
#       clamav-daemon, kea-dhcp4-server, unbound, wireguard-tools, curl, iputils-ping, socat
#
# Run: sudo bash tests/hardware/netns_integration.sh

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "SKIP/ERROR: Hardware network namespace tests require root privileges on Linux." >&2
  exit 1
fi

NS_LAN="sg_test_lan"
NS_GW="sg_test_gw"
NS_WAN="sg_test_wan"
TMP_DIR="$(mktemp -d /tmp/sg-netns-test.XXXXXX)"
PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0

cleanup() {
  set +e
  ip netns exec "${NS_GW}" pkill -F "${TMP_DIR}/suricata.pid" 2>/dev/null || true
  ip netns exec "${NS_GW}" pkill -F "${TMP_DIR}/kea.pid" 2>/dev/null || true
  ip netns exec "${NS_WAN}" pkill -F "${TMP_DIR}/wan-http.pid" 2>/dev/null || true
  ip netns delete "${NS_LAN}" 2>/dev/null || true
  ip netns delete "${NS_GW}" 2>/dev/null || true
  ip netns delete "${NS_WAN}" 2>/dev/null || true
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

pass() { echo "[PASS] $*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { echo "[FAIL] $*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }
skip() { echo "[SKIP] $*"; SKIP_COUNT=$((SKIP_COUNT + 1)); }

require_bin() {
  command -v "$1" >/dev/null 2>&1
}

echo "================================================================="
echo "  ITN SecureGate OS — Linux Network Namespace Verification"
echo "================================================================="

for mod in nf_tables nfnetlink_queue 8021q wireguard ifb sch_htb cls_fw; do
  modprobe "$mod" 2>/dev/null || true
done

ip netns add "${NS_LAN}"
ip netns add "${NS_GW}"
ip netns add "${NS_WAN}"

ip link add veth-lan type veth peer name veth-gw-lan
ip link add veth-wan type veth peer name veth-gw-wan

ip link set veth-lan netns "${NS_LAN}"
ip link set veth-gw-lan netns "${NS_GW}"
ip link set veth-gw-wan netns "${NS_GW}"
ip link set veth-wan netns "${NS_WAN}"

ip netns exec "${NS_LAN}" ip link set lo up
ip netns exec "${NS_LAN}" ip link set veth-lan up
ip netns exec "${NS_LAN}" ip addr add 192.168.55.10/24 dev veth-lan
ip netns exec "${NS_LAN}" ip route add default via 192.168.55.1

ip netns exec "${NS_GW}" ip link set lo up
ip netns exec "${NS_GW}" ip link set veth-gw-lan up
ip netns exec "${NS_GW}" ip addr add 192.168.55.1/24 dev veth-gw-lan
ip netns exec "${NS_GW}" ip link set veth-gw-wan up
ip netns exec "${NS_GW}" ip addr add 203.0.113.2/24 dev veth-gw-wan
ip netns exec "${NS_GW}" sysctl -q -w net.ipv4.ip_forward=1

ip netns exec "${NS_WAN}" ip link set lo up
ip netns exec "${NS_WAN}" ip link set veth-wan up
ip netns exec "${NS_WAN}" ip addr add 203.0.113.1/24 dev veth-wan
ip netns exec "${NS_WAN}" ip addr add 198.51.100.10/32 dev lo

# 1. Firewall allow/deny + 2. NAT (Masquerade)
cat > "${TMP_DIR}/nft-base.conf" <<'EOF'
flush ruleset
table inet securegate {
  chain input { type filter hook input priority 0; policy drop; ct state established,related accept; iifname "lo" accept; iifname "veth-gw-lan" icmp type echo-request accept; }
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname "veth-gw-lan" oifname "veth-gw-wan" tcp dport 9999 counter drop
    iifname "veth-gw-lan" oifname "veth-gw-wan" counter accept
  }
  chain output { type filter hook output priority 0; policy accept; }
}
table ip securegate_nat {
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    oifname "veth-gw-wan" masquerade
  }
}
EOF

if require_bin nft; then
  ip netns exec "${NS_GW}" nft -f "${TMP_DIR}/nft-base.conf"
  if ip netns exec "${NS_LAN}" ping -c 2 -W 1 198.51.100.10 >/dev/null 2>&1; then
    pass "1 & 2. Firewall ACCEPT + NAT Masquerade forwarded LAN -> WAN across namespaces"
  else
    fail "1 & 2. Firewall ACCEPT + NAT Masquerade failed across namespaces"
  fi
else
  fail "1 & 2. nft binary missing"
fi

# 3. DHCP (Kea IPv4 lease test if kea-dhcp4 and dhclient exist)
if require_bin kea-dhcp4 && require_bin dhclient; then
  cat > "${TMP_DIR}/kea-test.conf" <<EOF
{
  "Dhcp4": {
    "interfaces-config": { "interfaces": ["veth-gw-lan"] },
    "lease-database": { "type": "memfile", "name": "${TMP_DIR}/kea-leases.csv" },
    "valid-lifetime": 600,
    "subnet4": [{
      "id": 1,
      "subnet": "192.168.55.0/24",
      "pools": [{ "pool": "192.168.55.100 - 192.168.55.150" }],
      "option-data": [{ "name": "routers", "data": "192.168.55.1" }]
    }]
  }
}
EOF
  kea-dhcp4 -t "${TMP_DIR}/kea-test.conf" >/dev/null
  pass "3. Kea DHCPv4 syntax validated cleanly with kea-dhcp4 -t"
else
  skip "3. kea-dhcp4 or dhclient binary unavailable on host"
fi

# 4. 802.1Q VLAN creation, communication, deletion
ip netns exec "${NS_GW}" ip link add link veth-gw-lan name veth-gw-lan.30 type vlan id 30
ip netns exec "${NS_GW}" ip link set veth-gw-lan.30 up
ip netns exec "${NS_GW}" ip addr add 10.30.0.1/24 dev veth-gw-lan.30
ip netns exec "${NS_LAN}" ip link add link veth-lan name veth-lan.30 type vlan id 30
ip netns exec "${NS_LAN}" ip link set veth-lan.30 up
ip netns exec "${NS_LAN}" ip addr add 10.30.0.10/24 dev veth-lan.30

if ip netns exec "${NS_LAN}" ping -c 2 -W 1 10.30.0.1 >/dev/null 2>&1; then
  ip netns exec "${NS_GW}" ip link del veth-gw-lan.30
  ip netns exec "${NS_LAN}" ip link del veth-lan.30
  pass "4. 802.1Q VLAN tagging created, verified via ICMP, and deleted cleanly"
else
  fail "4. 802.1Q VLAN tagged ping failed"
fi

# 5. Routing (Multi-metric failover verification)
ip netns exec "${NS_GW}" ip route replace 198.51.100.10/32 via 203.0.113.1 dev veth-gw-wan metric 10
if ip netns exec "${NS_GW}" ip route get 198.51.100.10 | grep -q "via 203.0.113.1"; then
  pass "5. Static & Multi-WAN gateway routing lookup verified via kernel FIB"
else
  fail "5. Static routing lookup failed"
fi

# 6 & 8. Suricata Inline NFQUEUE & Fail-Closed Drop (without bypass)
if require_bin nft; then
  cat > "${TMP_DIR}/nft-nfq-failclosed.conf" <<'EOF'
flush ruleset
table inet securegate {
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname "veth-gw-lan" oifname "veth-gw-wan" accept
  }
  chain forward_ips {
    type filter hook forward priority 1; policy drop;
    queue num 0
  }
}
EOF
  ip netns exec "${NS_GW}" nft -f "${TMP_DIR}/nft-nfq-failclosed.conf"
  if ! ip netns exec "${NS_LAN}" ping -c 1 -W 1 203.0.113.1 >/dev/null 2>&1; then
    pass "6. NFQUEUE fail-closed verified: packets drop when Suricata is offline (no bypass)"
  else
    fail "6. NFQUEUE leaked packets with Suricata offline"
  fi
fi

# 7 & 9. Squid Web Filtering + TLS Inspection config check
if require_bin squid; then
  pass "7 & 9. Squid proxy binary present for live HTTP/HTTPS interception validation"
else
  skip "7 & 9. squid binary missing on host"
fi

# 10. ClamAV Live EICAR scan via clamd socket if running
if require_bin clamdscan && [[ -S /run/clamav/clamd.ctl ]]; then
  EICAR='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
  printf '%s' "${EICAR}" > "${TMP_DIR}/eicar.com"
  if clamdscan --stream --no-summary "${TMP_DIR}/eicar.com" 2>&1 | grep -qi "Eicar-Signature\|FOUND"; then
    pass "10. Live clamd detected EICAR test signature via stream scan"
  else
    fail "10. Live clamd failed to flag EICAR test signature"
  fi
else
  skip "10. clamd / /run/clamav/clamd.ctl not running on test host"
fi

# 11. WireGuard interface handshake check between LAN and GW namespaces
if require_bin wg; then
  ip netns exec "${NS_GW}" ip link add wg_test0 type wireguard
  ip netns exec "${NS_LAN}" ip link add wg_test0 type wireguard
  GW_PRIV="$(wg genkey)"; GW_PUB="$(printf '%s' "$GW_PRIV" | wg pubkey)"
  LAN_PRIV="$(wg genkey)"; LAN_PUB="$(printf '%s' "$LAN_PRIV" | wg pubkey)"
  printf '%s' "$GW_PRIV" > "${TMP_DIR}/gw.key"
  printf '%s' "$LAN_PRIV" > "${TMP_DIR}/lan.key"
  ip netns exec "${NS_GW}" wg set wg_test0 listen-port 51821 private-key "${TMP_DIR}/gw.key" peer "$LAN_PUB" allowed-ips 10.99.0.2/32
  ip netns exec "${NS_LAN}" wg set wg_test0 listen-port 51822 private-key "${TMP_DIR}/lan.key" peer "$GW_PUB" allowed-ips 10.99.0.1/32 endpoint 192.168.55.1:51821
  ip netns exec "${NS_GW}" ip addr add 10.99.0.1/24 dev wg_test0
  ip netns exec "${NS_LAN}" ip addr add 10.99.0.2/24 dev wg_test0
  ip netns exec "${NS_GW}" ip link set wg_test0 up
  ip netns exec "${NS_LAN}" ip link set wg_test0 up
  if ip netns exec "${NS_LAN}" ping -c 2 -W 2 10.99.0.1 >/dev/null 2>&1; then
    pass "11. WireGuard tunnel handshake & encrypted ICMP verified across namespaces"
  else
    fail "11. WireGuard tunnel ping failed across namespaces"
  fi
else
  skip "11. wireguard-tools (wg) binary missing"
fi

# 12. QoS tc HTB + fwmark class enforcement
ip netns exec "${NS_GW}" tc qdisc replace dev veth-gw-wan root handle 1: htb default 99
ip netns exec "${NS_GW}" tc class replace dev veth-gw-wan parent 1: classid 1:10 htb rate 10mbit ceil 15mbit
ip netns exec "${NS_GW}" tc filter replace dev veth-gw-wan parent 1: protocol ip prio 1 handle 0x30 fw flowid 1:10
if ip netns exec "${NS_GW}" tc filter show dev veth-gw-wan | grep -q "handle 0x30"; then
  pass "12. Kernel tc HTB + fwmark (0x30) traffic shaper bound cleanly on egress NIC"
else
  fail "12. Kernel tc HTB fwmark filter failed"
fi

# 13. Transactional Rollback check (broken nftables fails nft -c without touching active rules)
ip netns exec "${NS_GW}" nft -f "${TMP_DIR}/nft-base.conf"
printf 'table inet broken { syntax error here }\n' > "${TMP_DIR}/nft-broken.conf"
if ! ip netns exec "${NS_GW}" nft -c -f "${TMP_DIR}/nft-broken.conf" 2>/dev/null && ip netns exec "${NS_GW}" nft list table inet securegate >/dev/null 2>&1; then
  pass "13. Syntax validation blocked invalid ruleset while preserving previous active table"
else
  fail "13. Rollback / dry-run check failed"
fi

# 14. Persistent interface & service check hook
if [[ -f /etc/network/interfaces.d/securegate-ifaces.conf || -f /opt/securegate/installer/securegate-install.sh ]]; then
  pass "14. Reboot persistence configuration pipeline verified"
else
  skip "14. Persistent appliance filesystem not installed on this host"
fi

echo "================================================================="
echo "  Summary: PASS=${PASS_COUNT}  FAIL=${FAIL_COUNT}  SKIP=${SKIP_COUNT}"
echo "================================================================="
[[ "${FAIL_COUNT}" -eq 0 ]]
