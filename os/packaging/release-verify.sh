#!/usr/bin/env bash
# ITN SecureGate OS 1.0 (GA) — Release Build & Hardening Verification Script
# Developed by INTERTECHNEEDS

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

echo "================================================================="
echo "  ITN SecureGate OS 1.0 — Release Integrity Verification"
echo "================================================================="

REQUIRED_FILES=(
  "os/iso-builder/build-iso.sh"
  "os/installer/securegate-install.sh"
  "os/installer/hardware-detect.sh"
  "os/bootloader/grub.cfg"
  "os/packaging/debian-control.txt"
  "documentation/architecture/SYSTEM_ARCHITECTURE.md"
  "documentation/release/RELEASE_NOTES_1.0.md"
  "engine/firewall/securegate_configd.go"
  "engine/packet-processing/xdp_fastpath.c"
  "database/schemas/001_initial_schema.sql"
)

echo "[1/5] Checking OS, installer, kernel, and daemon artifacts..."
for f in "${REQUIRED_FILES[@]}"; do
  if [[ ! -f "$f" ]]; then
    echo "ERROR: Missing required release artifact: $f" >&2
    exit 1
  fi
done

echo "[2/5] Verifying fail-closed WAN baseline and sysctl hardening definitions..."
grep -q "net.ipv4.conf.all.rp_filter = 1" os/iso-builder/build-iso.sh
grep -q "net.ipv4.tcp_syncookies = 1" os/iso-builder/build-iso.sh
grep -q "policy drop;" os/installer/securegate-install.sh
grep -q "NoNewPrivileges=true" os/packaging/debian-control.txt

echo "[3/5] Running TypeScript static typecheck (npm run lint)..."
npm run lint

echo "[4/5] Running automated unit & integration test suites..."
node --test $(find tests -name '*.test.ts' | sort)

echo "[5/5] Building production web management portal (npm run build)..."
npm run build

echo "================================================================="
echo "  SUCCESS: ITN SecureGate OS 1.0 passed all release gates."
echo "================================================================="
