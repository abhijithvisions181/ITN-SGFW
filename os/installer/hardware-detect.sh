#!/usr/bin/env bash
# ITN SecureGate OS — Hardware & NIC Auto-Detection Service
# Discovers physical/virtual Ethernet & SFP+ adapters, drivers, MACs, and link speeds.

set -euo pipefail

OUTPUT_FORMAT="${1:-json}"

detect_nics() {
  local first=1
  [[ "$OUTPUT_FORMAT" == "json" ]] && echo "["

  for net_path in /sys/class/net/*; do
    local iface
    iface=$(basename "$net_path")
    [[ "$iface" == "lo" ]] && continue
    [[ ! -d "$net_path/device" ]] && continue

    local mac driver pci_slot speed link_state model
    mac=$(cat "$net_path/address" 2>/dev/null || echo "00:00:00:00:00:00")
    driver=$(basename "$(readlink -f "$net_path/device/driver" 2>/dev/null)" 2>/dev/null || echo "unknown")
    pci_slot=$(basename "$(readlink -f "$net_path/device" 2>/dev/null)" 2>/dev/null || echo "unknown")
    speed=$(cat "$net_path/speed" 2>/dev/null || echo "0")
    [[ "$speed" -lt 0 ]] 2>/dev/null && speed=0
    link_state=$(cat "$net_path/operstate" 2>/dev/null || echo "down")
    model=$(lspci -s "${pci_slot#0000:}" 2>/dev/null | cut -d: -f3- | xargs || echo "Generic Network Controller")

    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
      [[ $first -eq 0 ]] && echo ","
      first=0
      printf '  {"interface":"%s","mac":"%s","driver":"%s","pci_slot":"%s","speed_mbps":%s,"operstate":"%s","model":"%s"}' \
        "$iface" "$mac" "$driver" "$pci_slot" "$speed" "$link_state" "$model"
    else
      printf "%-10s %-18s %-12s %-10s %-8s %s\n" "$iface" "$mac" "$driver" "${speed}Mbps" "$link_state" "$model"
    fi
  done

  [[ "$OUTPUT_FORMAT" == "json" ]] && echo -e "\n]"
}

detect_nics
