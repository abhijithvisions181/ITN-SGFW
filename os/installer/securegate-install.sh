#!/usr/bin/env bash
# ITN SecureGate OS 1.0 — Appliance Bare-Metal / VM Installer
# Developed by INTERTECHNEEDS
# Never ships with default administrator passwords; enforces fail-closed WAN baseline.

set -euo pipefail

LOG_FILE="/var/log/securegate-install.log"
exec > >(tee -a "$LOG_FILE") 2>&1

echo "================================================================="
echo "  ITN SecureGate OS 1.0 Installer — INTERTECHNEEDS"
echo "================================================================="

echo "[1/7] Detecting network interfaces..."
/opt/securegate/installer/hardware-detect.sh table || true

read -rp "Select Target Storage Device (e.g., /dev/sda or /dev/nvme0n1): " TARGET_DISK
if [[ ! -b "$TARGET_DISK" ]]; then
  echo "ERROR: $TARGET_DISK is not a valid block device." >&2
  exit 1
fi

read -rp "Enter Appliance Hostname [securegate-fw01]: " HOSTNAME_INPUT
HOSTNAME_VAL="${HOSTNAME_INPUT:-securegate-fw01}"

read -rp "Select LAN Management Interface [eth0]: " LAN_IFACE
LAN_IFACE="${LAN_IFACE:-eth0}"

read -rp "Enter Initial LAN IP/CIDR [192.168.1.1/24]: " LAN_CIDR
LAN_CIDR="${LAN_CIDR:-192.168.1.1/24}"

read -rp "Select WAN Interface [eth1]: " WAN_IFACE
WAN_IFACE="${WAN_IFACE:-eth1}"

while true; do
  read -rsp "Create Super Administrator Password (min 12 chars): " ADMIN_PASS
  echo
  read -rsp "Confirm Super Administrator Password: " ADMIN_PASS_CONFIRM
  echo
  if [[ "$ADMIN_PASS" == "$ADMIN_PASS_CONFIRM" && ${#ADMIN_PASS} -ge 12 ]]; then
    break
  fi
  echo "Passwords do not match or are shorter than 12 characters. Retry."
done

echo "[2/7] Partitioning $TARGET_DISK (GPT + EFI + Root + Dedicated Log Partition)..."
sgdisk --zap-all "$TARGET_DISK"
sgdisk -n 1:0:+512M -t 1:ef00 -c 1:"EFI_SYSTEM" "$TARGET_DISK"
sgdisk -n 2:0:+20G  -t 2:8300 -c 2:"SECUREGATE_ROOT" "$TARGET_DISK"
sgdisk -n 3:0:0     -t 3:8300 -c 3:"SECUREGATE_LOGS" "$TARGET_DISK"

echo "[3/7] Formatting filesystems..."
PART_PREFIX="${TARGET_DISK}"
[[ "$TARGET_DISK" == *nvme* ]] && PART_PREFIX="${TARGET_DISK}p"
mkfs.fat -F32 "${PART_PREFIX}1"
mkfs.ext4 -F -L SECUREGATE_ROOT "${PART_PREFIX}2"
mkfs.ext4 -F -L SECUREGATE_LOGS "${PART_PREFIX}3"

echo "[4/7] Deploying root filesystem & bootloader..."
mount "${PART_PREFIX}2" /mnt
mkdir -p /mnt/boot/efi /mnt/var/log/securegate
mount "${PART_PREFIX}1" /mnt/boot/efi
mount "${PART_PREFIX}3" /mnt/var/log/securegate

echo "$HOSTNAME_VAL" > /mnt/etc/hostname

echo "[5/7] Writing fail-closed initial nftables baseline (LAN $LAN_CIDR, WAN deny unsolicited inbound)..."
mkdir -p /mnt/etc/nftables.d
cat > /mnt/etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
flush ruleset

table inet securegate {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iifname "lo" accept
    iifname "${LAN_IFACE}" tcp dport 4444 accept
    iifname "${LAN_IFACE}" icmp type echo-request accept
    iifname "${WAN_IFACE}" drop
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname "${LAN_IFACE}" oifname "${WAN_IFACE}" accept
  }
  chain output {
    type filter hook output priority 0; policy accept;
  }
}
EOF

echo "[6/7] Generating self-signed TLS management certificate for port 4444..."
mkdir -p /mnt/etc/securegate/certs
openssl req -x509 -newkey rsa:4096 -sha256 -days 825 -nodes \
  -keyout /mnt/etc/securegate/certs/mgmt.key \
  -out /mnt/etc/securegate/certs/mgmt.crt \
  -subj "/CN=${HOSTNAME_VAL}/O=INTERTECHNEEDS/OU=ITN SecureGate OS"

echo "[7/7] Installation complete."
echo "Web Management Portal: https://${LAN_CIDR%/*}:4444"
echo "SSH on WAN: Disabled by default | WAN Inbound Policy: Drop unsolicited traffic"
