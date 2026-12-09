// ITN SecureGate OS — Linux iproute2, Bond/Bridge/VLAN & tc HTB Compiler
// Produces deterministic Linux network configuration commands from SecureGateState.

import type { SecureGateState } from '../types.ts';

export function compileIproute2Script(state: SecureGateState): string {
  const lines: string[] = [
    '#!/usr/bin/env bash',
    `# ITN SecureGate OS — Linux iproute2 & tc Configuration (${state.appliance.hostname})`,
    'set -euo pipefail',
    '',
    '# 1. Interfaces, VLANs, Bridges & Bonds',
  ];

  for (const iface of state.interfaces) {
    if (iface.nicType === 'VLAN' && iface.parentInterface && iface.vlanId) {
      lines.push(
        `ip link show "${iface.linuxName}" >/dev/null 2>&1 || ip link add link "${iface.parentInterface}" name "${iface.linuxName}" type vlan id ${iface.vlanId}`,
      );
    } else if (iface.nicType === 'BRIDGE') {
      lines.push(`ip link show "${iface.linuxName}" >/dev/null 2>&1 || ip link add name "${iface.linuxName}" type bridge`);
    } else if (iface.nicType === 'BOND') {
      lines.push(`ip link show "${iface.linuxName}" >/dev/null 2>&1 || ip link add name "${iface.linuxName}" type bond mode 802.3ad`);
    }
    lines.push(`ip link set dev "${iface.linuxName}" mtu ${iface.mtu} ${iface.adminUp ? 'up' : 'down'}`);
    if (iface.addressMode === 'STATIC' && iface.ipv4Cidr) {
      lines.push(`ip addr replace "${iface.ipv4Cidr}" dev "${iface.linuxName}"`);
    }
  }

  lines.push('');
  lines.push('# 2. Static & Policy Routing');
  for (const rt of state.staticRoutes) {
    if (!rt.enabled) continue;
    lines.push(`ip route replace ${rt.destinationCidr} via ${rt.gateway} dev ${rt.interfaceName} metric ${rt.metric} table ${rt.routingTable}`);
  }

  lines.push('');
  lines.push('# 3. Traffic Control (tc HTB QoS)');
  const qosInterfaces = Array.from(new Set(state.qosPolicies.filter((q) => q.enabled).map((q) => q.interfaceName)));
  for (const dev of qosInterfaces) {
    lines.push(`tc qdisc replace dev "${dev}" root handle 1: htb default 30`);
    lines.push(`tc class replace dev "${dev}" parent 1: classid 1:1 htb rate 1000mbit ceil 1000mbit`);
  }
  for (const q of state.qosPolicies) {
    if (!q.enabled) continue;
    lines.push(
      `tc class replace dev "${q.interfaceName}" parent 1:1 classid 1:${q.priorityClass}0 htb rate ${q.guaranteedMbps}mbit ceil ${q.ceilingMbps}mbit prio ${q.priorityClass} # ${q.name}`,
    );
  }

  return lines.join('\n');
}
