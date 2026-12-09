#!/usr/bin/env bash
# ITN SecureGate OS 1.0 — Appliance Bare-Metal / Sophos XG 430 Installer
# Developed by INTERTECHNEEDS
# Enforces fail-closed WAN baseline, HTTPS port 4444 management, zero plaintext passwords on disk, and strict error checking.

set -euo pipefail

LOG_FILE="/var/log/securegate-install.log"
exec > >(tee -a "$LOG_FILE") 2>&1

cleanup_mounts() {
  for mp in /mnt/dev /mnt/proc /mnt/sys /mnt/boot/efi /mnt/var/log/securegate /mnt; do
    if mountpoint -q "$mp" 2>/dev/null; then
      umount "$mp" || true
    fi
  done
}
trap cleanup_mounts ERR

echo "================================================================="
echo "  ITN SecureGate OS 1.0 Bare-Metal Installer — INTERTECHNEEDS"
echo "================================================================="

echo "[1/8] Detecting physical PCI network interfaces via sysfs..."
/opt/securegate/installer/hardware-detect.sh table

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
LAN_IP="${LAN_CIDR%/*}"

read -rp "Select WAN Interface [eth1]: " WAN_IFACE
WAN_IFACE="${WAN_IFACE:-eth1}"

if [[ "$LAN_IFACE" == "$WAN_IFACE" ]]; then
  echo "ERROR: LAN and WAN interfaces cannot be identical." >&2
  exit 1
fi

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

echo "[2/8] Partitioning $TARGET_DISK (GPT + BIOS Boot + EFI + Root + Log Partition)..."
sgdisk --zap-all "$TARGET_DISK"
sgdisk -n 1:0:+2M   -t 1:ef02 -c 1:"BIOS_BOOT" "$TARGET_DISK"
sgdisk -n 2:0:+512M -t 2:ef00 -c 2:"EFI_SYSTEM" "$TARGET_DISK"
sgdisk -n 3:0:+24G  -t 3:8300 -c 3:"SECUREGATE_ROOT" "$TARGET_DISK"
sgdisk -n 4:0:0     -t 4:8300 -c 4:"SECUREGATE_LOGS" "$TARGET_DISK"
partprobe "$TARGET_DISK"
udevadm settle
sleep 1

echo "[3/8] Formatting filesystems..."
PART_PREFIX="${TARGET_DISK}"
[[ "$TARGET_DISK" == *nvme* ]] && PART_PREFIX="${TARGET_DISK}p"
mkfs.fat -F32 "${PART_PREFIX}2"
mkfs.ext4 -F -L SECUREGATE_ROOT "${PART_PREFIX}3"
mkfs.ext4 -F -L SECUREGATE_LOGS "${PART_PREFIX}4"

echo "[4/8] Deploying Debian NGFW OS image & SecureGate binaries to $TARGET_DISK..."
mkdir -p /mnt
mount "${PART_PREFIX}3" /mnt
mkdir -p /mnt/boot/efi /mnt/var/log/securegate
mount "${PART_PREFIX}2" /mnt/boot/efi
mount "${PART_PREFIX}4" /mnt/var/log/securegate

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
EFI_UUID="$(blkid -s UUID -o value "${PART_PREFIX}2")"
if [[ -z "${EFI_UUID}" ]]; then
  echo "ERROR: Unable to read UUID of EFI partition ${PART_PREFIX}2." >&2
  exit 1
fi
echo "UUID=${EFI_UUID}  /boot/efi  vfat  umask=0077  0  1" >> /mnt/etc/fstab

echo "$HOSTNAME_VAL" > /mnt/etc/hostname
cat > /mnt/etc/hosts <<EOF
127.0.0.1 localhost
127.0.1.1 ${HOSTNAME_VAL}
EOF

echo "[5/8] Configuring persistent LAN/WAN interface baseline..."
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

echo "[6/8] Writing fail-closed initial nftables baseline (HTTPS 4444 only) & appliance PKI..."
mkdir -p \
  /mnt/etc/nftables.d \
  /mnt/etc/securegate/certs \
  /mnt/etc/securegate/pki \
  /mnt/etc/wireguard \
  /mnt/etc/squid/categories \
  /mnt/var/lib/unbound/rpz

cat > /mnt/etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
flush ruleset

table inet securegate {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iifname "lo" accept
    iifname "${LAN_IFACE}" tcp dport 4444 accept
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
  -subj "/CN=${HOSTNAME_VAL}/O=INTERTECHNEEDS/OU=ITN SecureGate OS" \
  -addext "subjectAltName=DNS:${HOSTNAME_VAL},DNS:localhost,IP:${LAN_IP},IP:127.0.0.1"
chown root:securegate-ctrl /mnt/etc/securegate/certs/mgmt.crt /mnt/etc/securegate/certs/mgmt.key
chmod 0644 /mnt/etc/securegate/certs/mgmt.crt
chmod 0640 /mnt/etc/securegate/certs/mgmt.key

openssl req -x509 -new -nodes -newkey rsa:4096 -sha256 -days 1825 \
  -keyout /mnt/etc/securegate/certs/tls-ca.key \
  -out /mnt/etc/securegate/certs/tls-ca.crt \
  -subj "/CN=ITN-SecureGate-Internal-Inspection-CA/O=INTERTECHNEEDS" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
chmod 0600 /mnt/etc/securegate/certs/tls-ca.key
chmod 0644 /mnt/etc/securegate/certs/tls-ca.crt

# OpenVPN PKI baseline & WireGuard host keypair
openssl req -x509 -new -nodes -newkey rsa:4096 -sha256 -days 1825 \
  -keyout /mnt/etc/securegate/pki/vpn-ca.key \
  -out /mnt/etc/securegate/pki/vpn-ca.crt \
  -subj "/CN=ITN-SecureGate-VPN-CA/O=INTERTECHNEEDS" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey rsa:2048 -nodes \
  -keyout /mnt/etc/securegate/pki/vpn-server.key \
  -out /tmp/vpn-server.csr \
  -subj "/CN=${HOSTNAME_VAL}-vpn/O=INTERTECHNEEDS"
openssl x509 -req -in /tmp/vpn-server.csr \
  -CA /mnt/etc/securegate/pki/vpn-ca.crt \
  -CAkey /mnt/etc/securegate/pki/vpn-ca.key \
  -CAcreateserial \
  -out /mnt/etc/securegate/pki/vpn-server.crt \
  -days 825 -sha256
rm -f /tmp/vpn-server.csr
openvpn --genkey secret /mnt/etc/securegate/pki/ta.key
chmod 0600 /mnt/etc/securegate/pki/vpn-ca.key /mnt/etc/securegate/pki/vpn-server.key /mnt/etc/securegate/pki/ta.key

umask 077
wg genkey | tee /mnt/etc/wireguard/server.key | wg pubkey > /mnt/etc/wireguard/server.pub
umask 022

# Persistent session signing secret for API daemon (owned by root:securegate-ctrl, 0640)
cat > /mnt/etc/securegate/session.env <<EOF
SESSION_SECRET=$(openssl rand -hex 32)
EOF
chown root:securegate-ctrl /mnt/etc/securegate/session.env
chmod 0640 /mnt/etc/securegate/session.env

echo "[7/8] Seeding Super Administrator scrypt hash (no plaintext secrets) & installing GRUB/services..."
mkdir -p /mnt/opt/securegate/management/data

ADMIN_SCRYPT_HASH="$(ADMIN_PASS_INPUT="$ADMIN_PASS" node -e '
const crypto = require("node:crypto");
const pass = process.env.ADMIN_PASS_INPUT || "";
const salt = crypto.randomBytes(16).toString("hex");
const derived = crypto.scryptSync(pass, salt, 64).toString("hex");
process.stdout.write(salt + ":" + derived);
')"
unset ADMIN_PASS ADMIN_PASS_CONFIRM

mount --bind /dev /mnt/dev
mount --bind /proc /mnt/proc
mount --bind /sys /mnt/sys

# Seed state store directly inside chroot with scrypt hash; fail loudly on error
chroot /mnt env SEED_HASH="${ADMIN_SCRYPT_HASH}" /bin/bash -c '
set -euo pipefail
cd /opt/securegate/management
/usr/bin/node --input-type=module -e "
import { configStore } from '\''./management/configd/store.ts'\'';
configStore.setAdminCredentialHash(process.env.SEED_HASH);
"
chown -R securegate-api:securegate-ctrl /opt/securegate/management/data
chmod 0750 /opt/securegate/management/data
chmod 0640 /opt/securegate/management/data/securegate-state.json
'
unset ADMIN_SCRYPT_HASH

# Initialize stub Unbound RPZ & Squid category files so first daemon validations succeed cleanly
for rpz in bl-1 bl-2 bl-3; do
  if [[ ! -f "/mnt/var/lib/unbound/rpz/${rpz}.rpz" ]]; then
    cat > "/mnt/var/lib/unbound/rpz/${rpz}.rpz" <<EOF
\$TTL 300
@ IN SOA localhost. hostmaster.localhost. 1 3600 600 86400 300
@ IN NS localhost.
EOF
  fi
done
touch \
  /mnt/etc/squid/categories/malware.domains \
  /mnt/etc/squid/categories/phishing.domains \
  /mnt/etc/squid/categories/gambling.domains \
  /mnt/etc/squid/categories/adult-content.domains \
  /mnt/etc/squid/categories/file-sharing.domains
chown -R proxy:proxy /mnt/etc/squid/categories

cat > /mnt/etc/default/grub <<'EOF'
GRUB_DEFAULT=0
GRUB_TIMEOUT=5
GRUB_DISTRIBUTOR="ITN SecureGate OS 1.0"
GRUB_CMDLINE_LINUX_DEFAULT="quiet net.ifnames=0 biosdevname=0 console=tty0 console=ttyS0,115200n8"
GRUB_CMDLINE_LINUX="net.ifnames=0 biosdevname=0"
GRUB_TERMINAL="console serial"
GRUB_SERIAL_COMMAND="serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1"
EOF

# Install BIOS stage (uses BIOS_BOOT partition) and EFI stage (when booted in UEFI)
chroot /mnt grub-install --target=i386-pc --recheck "${TARGET_DISK}"
if [[ -d /sys/firmware/efi ]]; then
  chroot /mnt grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=ITN_SecureGate --removable --recheck
fi

chroot /mnt update-grub
if [[ ! -s /mnt/boot/grub/grub.cfg ]]; then
  echo "ERROR: GRUB configuration /mnt/boot/grub/grub.cfg was not generated." >&2
  exit 1
fi

# Enable mandatory core & NGFW systemd services (fail loudly if any unit missing or broken)
chroot /mnt systemctl enable \
  nftables \
  securegate-configd \
  securegate-api \
  kea-dhcp4-server \
  unbound \
  suricata \
  frr \
  strongswan \
  squid \
  c-icap \
  clamav-daemon \
  ssh

# Keepalived stays disabled until ACTIVE_PASSIVE HA mode is activated in the Web Console
chroot /mnt systemctl disable keepalived >/dev/null 2>&1 || true

cleanup_mounts
trap - ERR

echo "[8/8] Installation complete!"
echo "-----------------------------------------------------------------"
echo "  1. Remove installation USB drive and reboot appliance."
echo "  2. Plug management workstation into ${LAN_IFACE} (${LAN_CIDR})."
echo "  3. Open HTTPS Web Console: https://${LAN_IP}:4444"
echo "  4. SSH WAN: Disabled | WAN Policy: Drop unsolicited traffic"
echo "-----------------------------------------------------------------"
read -rp "Press ENTER to reboot now..." _
reboot
