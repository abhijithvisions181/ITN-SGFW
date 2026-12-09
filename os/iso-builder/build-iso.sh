#!/usr/bin/env bash
# ITN SecureGate OS — Bootable Debian 12 Minimal NGFW ISO Builder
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
NODE_MAJOR="22"

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: build-iso.sh must be run as root on a Debian 12 amd64 build host." >&2
  exit 1
fi

if [[ ! -f "${REPO_ROOT}/package-lock.json" ]]; then
  echo "ERROR: package-lock.json not found in ${REPO_ROOT}. Reproducible npm ci builds require package-lock.json." >&2
  exit 1
fi

echo "[1/8] Installing Debian live-build, Go toolchain, and base build tools..."
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  live-build debootstrap squashfs-tools xorriso grub-pc-bin grub-efi-amd64-bin \
  dosfstools mtools rsync golang-go curl gnupg ca-certificates

echo "[2/8] Ensuring Node.js ${NODE_MAJOR}.x LTS on build host..."
CURRENT_NODE_MAJOR="$(node -v 2>/dev/null | sed -E 's/^v([0-9]+).*/\1/' || echo 0)"
if [[ "${CURRENT_NODE_MAJOR}" -lt "${NODE_MAJOR}" ]]; then
  curl -fsSL "https://deb.nodesource.com/setup_${NODE_MAJOR}.x" | bash -
  apt-get install -y nodejs
fi
node -v
npm -v

echo "[3/8] Installing npm dependencies cleanly & compiling Vite UI + Go daemon from ${REPO_ROOT}..."
pushd "${REPO_ROOT}" >/dev/null
npm ci --no-audit --no-fund
npm run build
if [[ ! -f "${REPO_ROOT}/dist/index.html" ]]; then
  echo "ERROR: Vite production build did not emit dist/index.html." >&2
  exit 1
fi

mkdir -p /tmp/securegate-build-bin
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o /tmp/securegate-build-bin/securegate-configd engine/firewall/securegate_configd.go
if [[ ! -x /tmp/securegate-build-bin/securegate-configd ]]; then
  echo "ERROR: Failed to compile Go daemon securegate-configd." >&2
  exit 1
fi
popd >/dev/null

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}"
cd "${WORK_DIR}"

echo "[4/8] Configuring Debian minimal live-build environment (BIOS + UEFI + ttyS0)..."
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

echo "[5/8] Registering NodeSource Node.js ${NODE_MAJOR}.x APT repository inside live chroot..."
mkdir -p config/archives
curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o config/archives/nodesource.key.chroot
cat > config/archives/nodesource.list.chroot <<EOF
deb https://deb.nodesource.com/node_${NODE_MAJOR}.x nodistro main
EOF

echo "[6/8] Writing package manifest (full headless NGFW + ICAP/AV + Suricata stack)..."
mkdir -p config/package-lists
cat > config/package-lists/securegate.list.chroot <<'EOF'
linux-image-amd64
systemd-sysv
grub-pc
grub-efi-amd64
grub-pc-bin
grub-efi-amd64-bin
nftables
conntrack
iproute2
ethtool
pciutils
bridge-utils
ifenslave
vlan
suricata
suricata-update
zeek
frr
strongswan
openvpn
wireguard-tools
unbound
kea-dhcp4-server
squid-openssl
c-icap
squidclamav
clamav-daemon
clamav-freshclam
keepalived
conntrackd
openssl
ca-certificates
openssh-server
nodejs
libcap2-bin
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

echo "[7/8] Embedding ITN SecureGate OS management plane, Go daemon, systemd hardening & installer..."
mkdir -p config/includes.chroot/opt/securegate/installer
mkdir -p config/includes.chroot/opt/securegate/management/data
mkdir -p config/includes.chroot/opt/securegate/bootloader
mkdir -p config/includes.chroot/usr/local/bin
mkdir -p config/includes.chroot/etc/sysctl.d
mkdir -p config/includes.chroot/etc/modules-load.d
mkdir -p config/includes.chroot/etc/systemd/system
mkdir -p config/includes.chroot/etc/securegate/certs
mkdir -p config/includes.chroot/etc/securegate/pki
mkdir -p config/includes.chroot/var/log/securegate/suricata
mkdir -p config/includes.chroot/var/lib/securegate/snapshots

install -m 0755 /tmp/securegate-build-bin/securegate-configd config/includes.chroot/usr/local/bin/securegate-configd
install -m 0755 "${REPO_ROOT}/os/installer/securegate-install.sh" config/includes.chroot/opt/securegate/installer/securegate-install.sh
install -m 0755 "${REPO_ROOT}/os/installer/hardware-detect.sh" config/includes.chroot/opt/securegate/installer/hardware-detect.sh
install -m 0644 "${REPO_ROOT}/os/bootloader/grub.cfg" config/includes.chroot/opt/securegate/bootloader/grub.cfg
install -m 0644 "${REPO_ROOT}/os/packaging/debian-control.txt" config/includes.chroot/opt/securegate/debian-control.txt

# Stage management application with compiled dist/ and production node_modules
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

cat > config/includes.chroot/etc/modules-load.d/securegate.conf <<'EOF'
8021q
bonding
nf_conntrack
nfnetlink_queue
ifb
wireguard
EOF

cat > config/includes.chroot/etc/systemd/system/securegate-configd.service <<'EOF'
[Unit]
Description=ITN SecureGate OS Configuration & Firewall Daemon
After=network-pre.target
Before=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/securegate-configd --socket /run/securegate/configd.sock --group securegate-ctrl
RuntimeDirectory=securegate
RuntimeDirectoryMode=0750
Restart=always
RestartSec=2
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE CAP_SYS_MODULE CAP_CHOWN CAP_FOWNER
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
EOF

cat > config/includes.chroot/etc/systemd/system/securegate-api.service <<'EOF'
[Unit]
Description=ITN SecureGate OS Management Plane API & HTTPS Console (Port 4444)
After=network-online.target securegate-configd.service
Wants=network-online.target
Requires=securegate-configd.service

[Service]
Type=simple
User=securegate-api
Group=securegate-ctrl
WorkingDirectory=/opt/securegate/management
ExecStart=/usr/bin/node server.ts
EnvironmentFile=-/etc/securegate/session.env
Environment=NODE_ENV=production
Environment=SECUREGATE_HARDWARE_AUTOSCAN=1
Environment=SECUREGATE_HTTPS_PORT=4444
Environment=SECUREGATE_ENABLE_HTTPS=1
Environment=SECUREGATE_REQUIRE_HTTPS=1
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/opt/securegate/management/data /var/log/securegate
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

# Prepare privilege-separated accounts, Squid SSL cert DB, C-ICAP, Unbound RPZ, and Suricata dirs
mkdir -p config/hooks/live
cat > config/hooks/live/0100-securegate-setup.hook.chroot <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

groupadd --system --force securegate-ctrl
if ! id -u securegate-api >/dev/null 2>&1; then
  useradd --system --gid securegate-ctrl --home-dir /opt/securegate/management --shell /usr/sbin/nologin securegate-api
fi

mkdir -p \
  /opt/securegate/management/data \
  /var/spool/squid \
  /etc/securegate/certs \
  /etc/securegate/pki \
  /etc/squid/conf.d \
  /etc/squid/categories \
  /etc/c-icap \
  /etc/wireguard \
  /etc/network/interfaces.d \
  /var/lib/unbound/rpz \
  /var/lib/suricata/rules \
  /var/lib/securegate/snapshots \
  /var/log/securegate/suricata

chown -R securegate-api:securegate-ctrl /opt/securegate/management/data /var/log/securegate
chmod 0750 /opt/securegate/management/data /var/log/securegate

if [[ ! -x /usr/lib/squid/security_file_certgen ]]; then
  echo "ERROR: /usr/lib/squid/security_file_certgen missing (squid-openssl required)." >&2
  exit 1
fi
if [[ ! -d /var/spool/squid/ssl_db ]]; then
  /usr/lib/squid/security_file_certgen -c -s /var/spool/squid/ssl_db -M 16MB
fi
chown -R proxy:proxy /var/spool/squid /etc/squid/categories
EOF
chmod +x config/hooks/live/0100-securegate-setup.hook.chroot

echo "[8/8] Configuring live installer auto-launch on tty1 & serial ttyS0 and building ${ISO_NAME}..."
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

lb build

if [[ -f "live-image-${ARCH}.hybrid.iso" ]]; then
  mv "live-image-${ARCH}.hybrid.iso" "${WORK_DIR}/${ISO_NAME}"
  sha256sum "${WORK_DIR}/${ISO_NAME}" > "${WORK_DIR}/${ISO_NAME}.sha256"
  echo "SUCCESS: Built ${WORK_DIR}/${ISO_NAME}"
  echo "SHA-256: $(cat "${WORK_DIR}/${ISO_NAME}.sha256")"
else
  echo "ERROR: ISO generation failed. Inspect ${WORK_DIR}/build.log" >&2
  exit 1
fi
