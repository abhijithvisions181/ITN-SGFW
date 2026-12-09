#!/usr/bin/env bash
# ITN SecureGate OS — Complete Bootable Debian 12 Minimal ISO Builder
# Produces: /opt/securegate-iso-build/ITN-SecureGate-OS-1.0.iso (BIOS + UEFI + Serial ttyS0)
# Run from the cloned git repository root (or any subdir) on Debian 12 amd64 with root privileges.
# Developed by INTERTECHNEEDS

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
ISO_NAME="ITN-SecureGate-OS-1.0.iso"
WORK_DIR="/opt/securegate-iso-build"
DISTRO="bookworm"
ARCH="amd64"

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: build-iso.sh must be run as root on a Debian 12 build host." >&2
  exit 1
fi

echo "[1/7] Installing Debian live-build, Node.js, and Go toolchain dependencies..."
apt-get update
apt-get install -y live-build debootstrap squashfs-tools xorriso grub-pc-bin grub-efi-amd64-bin \
  dosfstools mtools rsync golang-go nodejs npm curl ca-certificates

echo "[2/7] Building ITN SecureGate OS web console and securegate-configd Go daemon from ${REPO_ROOT}..."
pushd "${REPO_ROOT}" >/dev/null
npm ci --no-audit --no-fund
npm run build
mkdir -p /tmp/securegate-build-bin
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/securegate-build-bin/securegate-configd engine/firewall/securegate_configd.go
popd >/dev/null

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}"
cd "${WORK_DIR}"

echo "[3/7] Configuring Debian minimal live-build environment (BIOS + UEFI + ttyS0)..."
lb config \
  --distribution "${DISTRO}" \
  --architectures "${ARCH}" \
  --archive-areas "main contrib non-free-firmware" \
  --bootappend-live "boot=live components quiet net.ifnames=0 biosdevname=0 console=tty0 console=ttyS0,115200n8" \
  --bootloader "grub-efi" \
  --binary-images iso-hybrid \
  --iso-application "ITN SecureGate OS 1.0" \
  --iso-publisher "INTERTECHNEEDS" \
  --iso-volume "ITN_SECUREGATE_1_0" \
  --debian-installer none

echo "[4/7] Writing package manifest (full headless NGFW appliance stack)..."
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
wireguard-tools
unbound
kea-dhcp4-server
squid-openssl
clamav-daemon
clamav-freshclam
keepalived
conntrackd
openssl
ca-certificates
openssh-server
nodejs
npm
rsync
parted
gdisk
dosfstools
e2fsprogs
dialog
curl
jq
traceroute
dnsutils
EOF

echo "[5/7] Embedding ITN SecureGate OS management plane, Go daemon, and installer..."
mkdir -p config/includes.chroot/opt/securegate/installer
mkdir -p config/includes.chroot/opt/securegate/management
mkdir -p config/includes.chroot/opt/securegate/bootloader
mkdir -p config/includes.chroot/usr/local/bin
mkdir -p config/includes.chroot/etc/sysctl.d
mkdir -p config/includes.chroot/etc/systemd/system
mkdir -p config/includes.chroot/var/log/securegate/suricata
mkdir -p config/includes.chroot/var/lib/securegate/snapshots

install -m 0755 /tmp/securegate-build-bin/securegate-configd config/includes.chroot/usr/local/bin/securegate-configd
install -m 0755 "${REPO_ROOT}/os/installer/securegate-install.sh" config/includes.chroot/opt/securegate/installer/securegate-install.sh
install -m 0755 "${REPO_ROOT}/os/installer/hardware-detect.sh" config/includes.chroot/opt/securegate/installer/hardware-detect.sh
install -m 0644 "${REPO_ROOT}/os/bootloader/grub.cfg" config/includes.chroot/opt/securegate/bootloader/grub.cfg
install -m 0644 "${REPO_ROOT}/os/packaging/debian-control.txt" config/includes.chroot/opt/securegate/debian-control.txt

# Copy production management application and compiled Vite assets
rsync -a \
  --exclude='.git' \
  --exclude='data' \
  --exclude='.env' \
  "${REPO_ROOT}/dist" \
  "${REPO_ROOT}/server.ts" \
  "${REPO_ROOT}/package.json" \
  "${REPO_ROOT}/package-lock.json" \
  "${REPO_ROOT}/tsconfig.json" \
  "${REPO_ROOT}/engine" \
  "${REPO_ROOT}/management" \
  "${REPO_ROOT}/security" \
  "${REPO_ROOT}/services" \
  "${REPO_ROOT}/ai" \
  "${REPO_ROOT}/public" \
  "${REPO_ROOT}/documentation" \
  "${REPO_ROOT}/node_modules" \
  config/includes.chroot/opt/securegate/management/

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
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE CAP_SYS_MODULE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
EOF

cat > config/includes.chroot/etc/systemd/system/securegate-api.service <<'EOF'
[Unit]
Description=ITN SecureGate OS Management Plane API & Web Console
After=network-online.target securegate-configd.service
Wants=network-online.target
Requires=securegate-configd.service

[Service]
Type=simple
WorkingDirectory=/opt/securegate/management
ExecStart=/usr/bin/npx tsx server.ts
Environment=NODE_ENV=production
Environment=SECUREGATE_HARDWARE_AUTOSCAN=1
NoNewPrivileges=true
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

# Prepare Squid SSL cert DB and unprivileged runtime dirs inside chroot
mkdir -p config/hooks/live
cat > config/hooks/live/0100-securegate-setup.hook.chroot <<'EOF'
#!/usr/bin/env bash
set -e
mkdir -p /var/spool/squid /etc/securegate/certs /etc/squid/conf.d /var/lib/unbound/rpz /var/lib/suricata/rules
if [ -x /usr/lib/squid/security_file_certgen ] && [ ! -d /var/spool/squid/ssl_db ]; then
  /usr/lib/squid/security_file_certgen -c -s /var/spool/squid/ssl_db -M 16MB || true
  chown -R proxy:proxy /var/spool/squid || true
fi
echo "8021q" >> /etc/modules
echo "bonding" >> /etc/modules
EOF
chmod +x config/hooks/live/0100-securegate-setup.hook.chroot

echo "[6/7] Configuring live installer auto-launch on tty1 & serial ttyS0..."
mkdir -p config/includes.chroot/etc/systemd/system/getty@tty1.service.d
cat > config/includes.chroot/etc/systemd/system/getty@tty1.service.d/override.conf <<'EOF'
[Service]
ExecStart=
ExecStart=-/opt/securegate/installer/securegate-install.sh
StandardInput=tty
StandardOutput=tty
EOF

mkdir -p config/includes.chroot/etc/systemd/system/serial-getty@ttyS0.service.d
cat > config/includes.chroot/etc/systemd/system/serial-getty@ttyS0.service.d/override.conf <<'EOF'
[Service]
ExecStart=
ExecStart=-/sbin/agetty --keep-baud 115200,38400,9600 ttyS0 vt220
EOF

echo "[7/7] Building ${ISO_NAME}..."
lb build

if [[ -f "live-image-${ARCH}.hybrid.iso" ]]; then
  mv "live-image-${ARCH}.hybrid.iso" "${WORK_DIR}/${ISO_NAME}"
  sha256sum "${WORK_DIR}/${ISO_NAME}" > "${WORK_DIR}/${ISO_NAME}.sha256"
  echo "SUCCESS: Built ${WORK_DIR}/${ISO_NAME}"
  echo "SHA-256: $(cat "${WORK_DIR}/${ISO_NAME}.sha256")"
else
  echo "ERROR: ISO generation failed. Check ${WORK_DIR}/build.log" >&2
  exit 1
fi
