#!/usr/bin/env bash
# ITN SecureGate OS — Bootable Debian Minimal ISO Builder
# Produces: ITN-SecureGate-OS-1.0.iso (BIOS + UEFI)
# Run on a Debian 12 (Bookworm) amd64 build host with root privileges.

set -euo pipefail

ISO_NAME="ITN-SecureGate-OS-1.0.iso"
WORK_DIR="/opt/securegate-iso-build"
DISTRO="bookworm"
ARCH="amd64"

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: build-iso.sh must be run as root on a Debian 12 build host." >&2
  exit 1
fi

echo "[1/6] Checking Debian live-build dependencies..."
apt-get update
apt-get install -y live-build debootstrap squashfs-tools xorriso grub-pc-bin grub-efi-amd64-bin dosfstools mtools

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}"
cd "${WORK_DIR}"

echo "[2/6] Configuring Debian minimal live-build environment..."
lb config \
  --distribution "${DISTRO}" \
  --architectures "${ARCH}" \
  --archive-areas "main contrib non-free-firmware" \
  --bootappend-live "boot=live components quiet net.ifnames=0 biosdevname=0" \
  --bootloader "grub-efi" \
  --binary-images iso-hybrid \
  --iso-application "ITN SecureGate OS 1.0" \
  --iso-publisher "INTERTECHNEEDS" \
  --iso-volume "ITN_SECUREGATE_1_0" \
  --debian-installer none

echo "[3/6] Writing package manifest (headless NGFW appliance stack)..."
mkdir -p config/package-lists
cat > config/package-lists/securegate.list.chroot <<'EOF'
linux-image-amd64
systemd-sysv
grub-pc
grub-efi-amd64
nftables
conntrack
iproute2
ethtool
pciutils
bridge-utils
ifenslave
vlan
suricata
zeek
frr
strongswan
openvpn
unbound
kea-dhcp4-server
clamav
keepalived
openssl
ca-certificates
openssh-server
parted
gdisk
dosfstools
e2fsprogs
dialog
curl
jq
EOF

echo "[4/6] Embedding ITN SecureGate OS installer and systemd services..."
mkdir -p config/includes.chroot/opt/securegate/installer
mkdir -p config/includes.chroot/etc/sysctl.d
mkdir -p config/includes.chroot/etc/systemd/system

cat > config/includes.chroot/etc/sysctl.d/99-securegate-hardening.conf <<'EOF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.netfilter.nf_conntrack_max = 524288
EOF

cat > config/includes.chroot/etc/systemd/system/securegate-configd.service <<'EOF'
[Unit]
Description=ITN SecureGate OS Configuration & Firewall Daemon
After=network-pre.target
Before=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/securegate-configd --socket /run/securegate/configd.sock
Restart=always
RestartSec=2
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

echo "[5/6] Configuring live installer auto-launch on tty1..."
mkdir -p config/includes.chroot/etc/systemd/system/getty@tty1.service.d
cat > config/includes.chroot/etc/systemd/system/getty@tty1.service.d/override.conf <<'EOF'
[Service]
ExecStart=
ExecStart=-/opt/securegate/installer/securegate-install.sh
StandardInput=tty
StandardOutput=tty
EOF

echo "[6/6] Building ${ISO_NAME}..."
lb build

if [[ -f "live-image-${ARCH}.hybrid.iso" ]]; then
  mv "live-image-${ARCH}.hybrid.iso" "${WORK_DIR}/${ISO_NAME}"
  sha256sum "${WORK_DIR}/${ISO_NAME}" > "${WORK_DIR}/${ISO_NAME}.sha256"
  echo "SUCCESS: Built ${WORK_DIR}/${ISO_NAME}"
else
  echo "ERROR: ISO generation failed. Check ${WORK_DIR}/build.log" >&2
  exit 1
fi
