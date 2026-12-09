# ITN SecureGate OS 1.0 (GA) — Release Notes

**Product:** ITN SecureGate OS 1.0 (Debian 12 Bookworm Minimal Appliance)  
**Vendor:** INTERTECHNEEDS  
**Target Hardware:** x86_64 Physical Appliances (Intel/AMD NICs, SFP/SFP+) & Virtual Machines (KVM, VMware ESXi, Hyper-V, Cloud)  
**Management Console:** `https://<lan-ip>:4444` (Fail-Closed WAN Default)

---

## Release Highlights

### 1. Operating System & Appliance Packaging
- Debian 12 (Bookworm) minimal headless distribution built via `os/iso-builder/build-iso.sh` into hybrid BIOS/UEFI image `ITN-SecureGate-OS-1.0.iso`.
- Automatic NIC & PCIe/SFP+ driver discovery (`os/installer/hardware-detect.sh`), GPT partitioning (`EFI_SYSTEM`, `SECUREGATE_ROOT`, `SECUREGATE_LOGS`), and GRUB2 dual VGA + serial console (`ttyS0 115200n8`) boot support.
- Systemd watchdog & daemon isolation (`securegate-configd.service`, `securegate-api.service`, `securegate-watchdog.service`).

### 2. Stateful Firewall, NAT, Routing & Multi-WAN
- Transactional `nftables` ruleset compiler (`inet securegate` table with hardware-capable flowtables, `ct state` matching, IPv4/IPv6 rules, and SNAT/DNAT/Masquerade/NAT loopback).
- Zone-based access control (LAN, WAN, DMZ, VPN) with strict per-zone management, SSH, and ICMP gating.
- Integrated `iproute2`, Kea DHCPv4, Unbound DoT/DNSSEC, FRRouting, Multi-WAN weighted ECMP & failover probes, and `tc` HTB QoS shaping.
- Live Packet & Policy Tracer simulating ingress zone, DNAT pre-routing, rule evaluation, egress routing, and attached security profiles.

### 3. Next-Generation Security Services
- Suricata IDS / Inline IPS (`NFQUEUE`) policy engine with custom local rules compiler and signature sync.
- Unbound RPZ DNS blocklists & Web Filter allow/deny/category enforcement.
- L7 Application Control (Allow / Block / Throttle) with `tc` bandwidth ceiling integration.
- TLS Deep Inspection policy manager with certificate-pinning domain exclusions and ClamAV attachment/download scanning limits.

### 4. Enterprise Administration & High Availability
- Keepalived VRRP Active-Passive HA cluster configuration, peer config sync, and `conntrackd` session synchronization support.
- strongSwan IKEv1/IKEv2 IPsec site-to-site VPN, OpenVPN SSL VPN, and WireGuard downloadable client configurations.
- 5-role RBAC enforcement (`Super Administrator`, `Administrator`, `Network Administrator`, `Security Administrator`, `Read-only Auditor`) with `scrypt` credential hashing, rate limiting, and atomic snapshot revisions.
- AES-256-GCM encrypted `.sgbak` configuration export/restore and SHA-256 + HMAC verified signed firmware updates.

### 5. Provider-Independent AI Firewall Administration
- Supports NVIDIA NIM, OpenAI-Compatible / Self-Hosted vLLM & Ollama, Google Gemini (`gemini-4-hydrogen`), and an offline Deterministic Safe Policy Engine.
- Enforces strict schema & network guardrail validation on every AI-generated proposal with mandatory dry-run diff inspection and explicit human approval before commit.
- Includes AI Threat Triage & Attacker Correlation, Firewall Rule Explainer with wildcard shadowing checks, and Live Provider Diagnostics.

---

## Upgrade & Verification Checklist
1. Claim or verify the Super Administrator passcode on first boot (no default password is ever shipped).
2. Run `os/packaging/release-verify.sh` on build hosts or verify Release Readiness inside **System & OS Builder -> Release Readiness (1.0 GA)**.
3. Export an encrypted `.sgbak` archive before applying signed updates.
