#!/usr/bin/env bash
# ITN SecureGate OS 1.0 — Appliance Bare-Metal / Sophos XG 430 Installer
# Developed by INTERTECHNEEDS
# Never ships with default administrator passwords; enforces fail-closed WAN baseline.

set -euo pipefail

LOG_FILE="/var/log/securegate-install.log"
exec > >(tee -a "$LOG_FILE") 2>&1

echo "================================================================="
echo "  ITN SecureGate OS 1.0 Bare-Metal Installer — INTERTECHNEEDS"
echo "================================================================="

echo "[1/8] Detecting physical PCI network interfaces via sysfs..."
/opt/securegate/installer/hardware-detect.sh table || true

echo ""
lsblk -d -o NAME,SIZE,MODEL,TRAN
echo ""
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

echo "[2/8] Partitioning $TARGET_DISK (GPT + EFI + Root + Dedicated Log Partition)..."
sgdisk --zap-all "$TARGET_DISK"
sgdisk -n 1:0:+512M -t 1:ef00 -c 1:"EFI_SYSTEM" "$TARGET_DISK"
sgdisk -n 2:0:+24G  -t 2:8300 -c 2:"SECUREGATE_ROOT" "$TARGET_DISK"
sgdisk -n 3:0:0     -t 3:8300 -c 3:"SECUREGATE_LOGS" "$TARGET_DISK"
partprobe "$TARGET_DISK" || true
sleep 2

echo "[3/8] Formatting filesystems..."
PART_PREFIX="${TARGET_DISK}"
[[ "$TARGET_DISK" == *nvme* ]] && PART_PREFIX="${TARGET_DISK}p"
mkfs.fat -F32 "${PART_PREFIX}1"
mkfs.ext4 -F -L SECUREGATE_ROOT "${PART_PREFIX}2"
mkfs.ext4 -F -L SECUREGATE_LOGS "${PART_PREFIX}3"

echo "[4/8] Deploying Debian NGFW OS image & SecureGate binaries to $TARGET_DISK..."
mkdir -p /mnt
mount "${PART_PREFIX}2" /mnt
mkdir -p /mnt/boot/efi /mnt/var/log/securegate
mount "${PART_PREFIX}1" /mnt/boot/efi
mount "${PART_PREFIX}3" /mnt/var/log/securegate

rsync -aAX --exclude='/dev/*' --exclude='/proc/*' --exclude='/sys/*' --exclude='/tmp/*' \
  --exclude='/run/*' --exclude='/mnt/*' --exclude='/media/*' --exclude='/lost+found' \
  --exclude='/etc/systemd/system/getty@tty1.service.d/override.conf' \
  / /mnt/

mkdir -p /mnt/dev /mnt/proc /mnt/sys /mnt/tmp /mnt/run /mnt/mnt
chmod 1777 /mnt/tmp

cat > /mnt/etc/fstab <<'EOF'
LABEL=SECUREGATE_ROOT  /                    ext4  errors=remount-ro  0  1
LABEL=SECUREGATE_LOGS  /var/log/securegate  ext4  defaults           0  2
EOF
EFI_UUID=$(blkid -s UUID -o value "${PART_PREFIX}1")
echo "UUID=${EFI_UUID}  /boot/efi  vfat  umask=0077  0  1" >> /mnt/etc/fstab

echo "$HOSTNAME_VAL" > /mnt/etc/hostname
cat > /mnt/etc/hosts <<EOF
127.0.0.1 localhost
127.0.1.1 ${HOSTNAME_VAL}
EOF

echo "[5/8] Configuring LAN/WAN interface baseline & persistent net rules..."
mkdir -p /mnt/etc/network/interfaces.d
cat > /mnt/etc/network/interfaces <<EOF
source /etc/network/interfaces.d/*
auto lo
iface lo inet loopback

auto ${LAN_IFACE}
iface ${LAN_IFACE} inet static
  address ${LAN_CIDR}

auto ${WAN_IFACE}
iface ${WAN_IFACE} inet dhcp
EOF

echo "[6/8] Writing fail-closed initial nftables baseline & TLS certificates..."
mkdir -p /mnt/etc/nftables.d /mnt/etc/securegate/certs
cat > /mnt/etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
flush ruleset

table inet securegate {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iifname "lo" accept
    iifname "${LAN_IFACE}" tcp dport { 3000, 4444 } accept
    iifname "${LAN_IFACE}" tcp dport 22 accept
    iifname "${LAN_IFACE}" udp dport { 53, 67 } accept
    iifname "${LAN_IFACE}" tcp dport 53 accept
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
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    oifname "${WAN_IFACE}" masquerade
  }
}
EOF

openssl req -x509 -newkey rsa:4096 -sha256 -days 825 -nodes \
  -keyout /mnt/etc/securegate/certs/mgmt.key \
  -out /mnt/etc/securegate/certs/mgmt.crt \
  -subj "/CN=${HOSTNAME_VAL}/O=INTERTECHNEEDS/OU=ITN SecureGate OS"

openssl req -x509 -new -nodes -newkey rsa:4096 -sha256 -days 1825 \
  -keyout /mnt/etc/securegate/certs/tls-ca.key \
  -out /mnt/etc/securegate/certs/tls-ca.crt \
  -subj "/CN=ITN-SecureGate-Internal-Inspection-CA/O=INTERTECHNEEDS"

echo "[7/8] Seeding Super Administrator credentials & enabling NGFW systemd services..."
mkdir -p /mnt/opt/securegate/management/data /mnt/etc/systemd/system/securegate-api.service.d
cat > /mnt/etc/systemd/system/securegate-api.service.d/admin-seed.conf <<EOF
[Service]
Environment="SECUREGATE_ADMIN_PASSCODE=${ADMIN_PASS}"
EOF
chmod 0600 /mnt/etc/systemd/system/securegate-api.service.d/admin-seed.conf

mount --bind /dev /mnt/dev
mount --bind /proc /mnt/proc
mount --bind /sys /mnt/sys

if [[ -d /sys/firmware/efi ]]; then
  chroot /mnt grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=ITN_SecureGate --recheck
else
  chroot /mnt grub-install --target=i386-pc "${TARGET_DISK}"
fi

cp /opt/securegate/bootloader/grub.cfg /mnt/boot/grub/grub.cfg || true
chroot /mnt update-grub || true
chroot /mnt systemctl enable nftables securegate-configd securegate-api kea-dhcp4-server unbound suricata frr strongswan squid keepalived ssh || true

umount /mnt/dev /mnt/proc /mnt/sys /mnt/boot/efi /mnt/var/log/securegate /mnt

echo "[8/8] Installation complete!"
echo "-----------------------------------------------------------------"
echo "  1. Remove installation USB drive and reboot appliance."
echo "  2. Plug management workstation into ${LAN_IFACE} (${LAN_CIDR})."
echo "  3. Open Web Console: http://${LAN_CIDR%/*}:3000"
echo "  4. SSH WAN: Disabled | WAN Inbound Policy: Drop unsolicited traffic"
echo "-----------------------------------------------------------------"
read -rp "Press ENTER to reboot now..." _
reboot
