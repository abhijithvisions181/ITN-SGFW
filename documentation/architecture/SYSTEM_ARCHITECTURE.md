# ITN SecureGate OS — Technical Architecture & Milestone 1 Specification

**Product:** ITN SecureGate OS (v1.0)
**Vendor:** INTERTECHNEEDS
**Category:** Enterprise Next-Generation Firewall Operating System
**Base OS:** Debian 12 (Bookworm) Minimal + Custom Hardened Networking Kernel

---

## 1. System Architecture Diagram

```
+----------------------------------------------------------------------------------+
|                       MANAGEMENT PLANE (Isolated / Port 4444)                    |
|                                                                                  |
|  +---------------------------+     HTTPS / TLS 1.3     +----------------------+  |
|  | Web Administration Portal | <=====================> |  Management REST API |  |
|  | (React 19 + TypeScript)   |   Bearer + CSRF + RBAC  |  (Express / Go API)  |  |
|  +---------------------------+                         +----------+-----------+  |
|                                                                   |              |
|  +---------------------------+     Restricted Tool API            |              |
|  |   AI Firewall Assistant   | -----------------------------------+              |
|  | (NVIDIA NIM / Provider IO)|   (Dry-Run + Risk Gate + Approval)                |
|  +---------------------------+                                    |              |
+-------------------------------------------------------------------|--------------+
                                                                    | Unix Socket /
                                                                    | Transactional RPC
+-------------------------------------------------------------------v--------------+
|                           CONTROL PLANE (securegate-configd)                     |
|                                                                                  |
|  +-----------------------+   +-----------------------+   +--------------------+  |
|  | Schema & Semantic     |-->| Atomic Snapshot Store |-->| Transactional      |  |
|  | Validator             |   | (SHA-256 Revisions)   |   | Rollback Manager   |  |
|  +-----------------------+   +-----------------------+   +---------+----------+  |
|                                                                    |              |
|        +-------------------+-------------------+-------------------+              |
|        v                   v                   v                   v              |
|  +-----------+       +-----------+       +-----------+       +-----------+       |
|  | nftables  |       | FRRouting |       | Suricata  |       | strongSwan|       |
|  | Compiler  |       | & iproute2|       | & Zeek    |       | & OpenVPN |       |
|  +-----+-----+       +-----+-----+       +-----+-----+       +-----+-----+       |
+--------|-------------------|-------------------|-------------------|-------------+
         |                   |                   |                   |
+--------v-------------------v-------------------v-------------------v-------------+
|                           DATA PLANE (Linux Kernel 6.x)                          |
|                                                                                  |
|  NICs (igb/ixgbe/mlx5/virtio) -> XDP/eBPF -> Netfilter/nftables -> Conntrack    |
|  -> tc (HTB QoS) -> NFQUEUE (Suricata IPS) -> Routing Tables -> Egress NICs      |
+----------------------------------------------------------------------------------+
```

---

## 2. Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| Base Operating System | Debian 12 Minimal | Hardened Linux distribution, systemd, GRUB2 BIOS/UEFI |
| Kernel & Packet Path | Linux Kernel, Netfilter, nftables, conntrack, iproute2, tc (HTB), XDP/eBPF | Stateful inspection, NAT, flowtables, QoS, policy routing |
| Intrusion & DPI | Suricata (NFQUEUE inline / AF_PACKET IDS), Zeek | L3-L7 signature detection, protocol & TLS metadata inspection |
| Dynamic Routing | FRRouting (zebra, ospfd, bgpd) | Static, PBR, OSPF, BGP, Multi-WAN failover |
| Network Services | Kea DHCP, Unbound DNS, Keepalived | DHCPv4/v6 leases, DNS-over-TLS/blocklists, VRRP HA |
| VPN Engines | strongSwan (IKEv1/IKEv2), OpenVPN, WireGuard-ready | Site-to-site IPsec and remote-access SSL VPN |
| Malware & Web | ClamAV, Unbound RPZ, Squid/ICAP-ready proxy | File scanning, category/domain/URL filtering |
| Control Daemon | `securegate-configd` (Go on appliance / TypeScript engine in dev) | Transactional validation, nftables compilation, rollback |
| Management Portal | React 19, TypeScript, Tailwind CSS v4, Express API | Sophos SFOS-inspired enterprise console |
| AI Assistant | Provider-independent LLM adapter (NVIDIA NIM primary, Gemini fallback) | NL rule synthesis, diagnostics, threat triage with approval |

---

## 3. Source Directory Structure

```
ITN-SECUREGATE/
├── os/
│   ├── kernel/                  # sysctl hardening & kernel module manifests
│   ├── bootloader/              # GRUB2 BIOS & UEFI configurations
│   ├── installer/               # hardware-detect.sh & securegate-install.sh
│   ├── iso-builder/             # live-build scripts for ITN-SecureGate-OS-1.0.iso
│   └── packaging/               # systemd units & Debian package control files
├── engine/
│   ├── firewall/                # securegate_configd.go & nftables_compiler.ts
│   ├── nat/                     # SNAT, DNAT, Masquerade, 1:1 NAT compilers
│   ├── routing/                 # Policy routing, Multi-WAN health probes
│   ├── conntrack/               # Connection state tracking models
│   └── packet-processing/       # XDP/eBPF & flowtable acceleration templates
├── security/
│   ├── ips/                     # Suricata policy & rule signatures
│   ├── ids/                     # Alert parsers & threat event models
│   ├── dpi/                     # L7 application classification engine
│   ├── web-filter/              # Category & domain/URL policy engine
│   ├── dns-protection/          # Unbound RPZ blocklists
│   ├── antivirus/               # ClamAV scan policies & signature tracking
│   └── tls-inspection/          # CA trust, pinning exceptions & policy rules
├── services/
│   ├── vpn/                     # strongSwan IPsec & OpenVPN profiles
│   ├── dhcp/                    # Kea DHCP scopes & reservations
│   ├── dns/                     # Unbound forwarding & internal zones
│   ├── monitoring/              # Telemetry & diagnostics collectors
│   └── ha/                      # Keepalived active-passive state sync
├── management/
│   ├── api/                     # Express REST API routers
│   ├── configd/                 # Transactional store, snapshots, rollback
│   ├── authentication/          # scrypt passwords, RBAC, Bearer tokens, MFA
│   ├── backup/                  # Encrypted archive export/restore
│   ├── update-manager/          # Signed update verification
│   └── audit/                   # Tamper-evident administrative audit log
├── ai/
│   ├── providers/               # Provider-independent LLM interface
│   ├── nvidia-nim/              # NVIDIA NIM OpenAI-compatible client
│   ├── assistant/               # NL firewall proposal & risk classifier
│   └── diagnostics/             # Threat analysis & troubleshooting prompts
├── database/
│   ├── migrations/              # Versioned SQL migrations
│   └── schemas/                 # 001_initial_schema.sql
├── frontend/ / src/             # React + TypeScript administration console
├── tests/                       # Unit & validation tests
└── documentation/               # Architecture, installation, and API docs
```

---

## 4. System Component Responsibilities

1. **`securegate-configd`**: Single source of truth for system configuration. Validates inputs, creates pre-change SHA-256 snapshots, compiles deterministic `nftables.conf`, runs `nft -c -f` syntax checks, applies atomically, and rolls back automatically on failure.
2. **Management API (`server.ts` / `management/api`)**: Enforces Bearer authentication, RBAC across 5 roles (`Super Administrator`, `Administrator`, `Network Administrator`, `Security Administrator`, `Read-only Auditor`), strict Zod/schema input validation, rate limiting, and audit logging.
3. **Security Engines**: Suricata (IPS/IDS), Zeek (DPI), ClamAV (AV), Unbound RPZ (DNS security), Web & App policies.
4. **AI Firewall Assistant**: Translates natural language requests into structured dry-run change proposals with risk scores (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), target impacts, and explicit human approval gates. Never holds shell access.

---

## 5. Network Architecture & Zones

- **Default Security Zones**: `WAN` (Untrusted external), `LAN` (Trusted internal), `DMZ` (Public-facing servers), `VPN` (Tunnel zone), plus custom VLAN/Bridge zones.
- **Default Policy**: Fail-closed. Unsolicited `WAN -> LAN` and `WAN -> Firewall` management access are dropped by default. Management plane binds exclusively to `LAN` on HTTPS port `4444`.
- **Packet Flow**: Ingress NIC -> XDP/eBPF -> `inet securegate` `prerouting` (DNAT / conntrack) -> `forward` (Zone policy -> IPS NFQUEUE -> App/Web filter -> QoS mark) -> `postrouting` (SNAT/Masquerade) -> Egress NIC.

---

## 6. Database Schema

Defined completely in `/database/schemas/001_initial_schema.sql` covering RBAC users, network objects, service objects, zones, physical/VLAN/bond/bridge interfaces, firewall rules, NAT rules, routing/Multi-WAN gateways, Kea DHCP scopes/leases, Unbound DNS policies, Suricata IPS alerts, Web/App/TLS/AV policies, IPsec/OpenVPN tunnels, Keepalived HA config, QoS policies, transactional config revisions, AI proposals, and audit logs.

---

## 7. REST API Specifications

All endpoints live under `/api/v1/*` and require `Authorization: Bearer <token>` (except `/api/v1/auth/status`, `/api/v1/auth/setup`, `/api/v1/auth/login`):
- `GET /api/v1/system/overview`: Appliance mode (`development-simulation` vs `linux-appliance`), OS telemetry, active revision, engine health.
- `GET/POST/PUT/DELETE /api/v1/firewall/rules`: CRUD + transactional validation + live `nftables` preview (`GET /api/v1/firewall/nftables-preview`).
- `POST /api/v1/firewall/rollback/:revisionId`: Restore previous verified snapshot.
- `GET/POST/DELETE /api/v1/nat/rules`: SNAT, DNAT, Masquerade, Port Forward, 1:1 NAT rules.
- `GET/POST/PUT /api/v1/network/interfaces`, `/zones`, `/routes`, `/multiwan`, `/dhcp`, `/dns`, `/objects`: Full network control plane.
- `GET/POST/PUT /api/v1/security/ips`, `/web-filter`, `/app-control`, `/tls-inspection`, `/antivirus`, `/events`: Security stack controls & Suricata event feed.
- `GET/POST/PUT /api/v1/vpn/ipsec`, `/openvpn`: Tunnel & remote user management.
- `GET/POST /api/v1/qos/policies`, `/ha/status`: Traffic shaping (`tc` HTB) and Keepalived HA.
- `POST /api/v1/diagnostics/run`: Safe allowlisted diagnostics (`ping`, `traceroute`, `dns`, `route`, `conntrack`).
- `POST /api/v1/ai/propose` & `POST /api/v1/ai/proposals/:id/approve`: AI dry-run proposal & human-approved execution.
- `GET /api/v1/system/artifacts`: Inspect & download OS ISO builder, installer, `securegate_configd.go`, and SQL schema.

---

## 8. Service Communication Design

- **Control Plane**: Management API sends validated JSON payloads to `securegate-configd`.
- **Transactional Commit Protocol**:
  1. `LOCK` configuration mutex.
  2. `VALIDATE` schema, CIDR syntax, zone references, and port ranges.
  3. `SNAPSHOT` current active state into `config_revisions` with SHA-256 digest.
  4. `COMPILE` target config files (`nftables.conf`, `frr.conf`, `kea-dhcp4.conf`, `unbound.conf`).
  5. `DRY_RUN` (`nft -c -f` on Linux appliance, structural AST check in dev mode).
  6. `APPLY` atomically (`nft -f`) or `ROLLBACK` immediately on non-zero exit.

---

## 9. Privilege Separation Model

1. **Web UI**: Unprivileged browser SPA; holds Bearer token in memory only (never `localStorage`).
2. **Management API**: Runs as unprivileged `securegate-api` user; zero shell execution (`exec`/`spawn` with `shell: true` strictly prohibited).
3. **`securegate-configd`**: Runs with minimal Linux capabilities (`CAP_NET_ADMIN`, `CAP_NET_RAW`) listening on a root-owned Unix socket `0660 securegate-api`.

---

## 10. ISO Creation Strategy (`ITN-SecureGate-OS-1.0.iso`)

Built via Debian `live-build` (`lb config` / `lb build`) in `/os/iso-builder/build-iso.sh`:
- Debian 12 Bookworm (`--distribution bookworm --architectures amd64`).
- Dual-boot GRUB2 (Legacy BIOS `isolinux`/`grub-pc` + UEFI `grub-efi-amd64-bin`).
- Live squashfs launches `/opt/securegate/installer/securegate-install.sh` on tty1.
- Target disk partitioned with GPT (EFI ESP + `/` ext4 + `/var/log/securegate` dedicated log partition + swap) so log floods never fill `/`.

---

## 11. Development Environment & Runtime Mode Transparency

- **Development Preview Mode (current AI Studio container)**: Runs the full Express + React + `securegate-configd` TypeScript compiler, transactional store, RBAC, nftables generator, and AI Assistant. Because container sandboxes lack kernel `CAP_NET_ADMIN` / physical NICs, live interface counters and IPS alerts are explicitly labeled **Development Simulation Telemetry**, while all firewall rule compilation, validation, snapshots, rollback, RBAC, and AI workflows execute for real on the backend.
- **Appliance Mode (Debian Linux target)**: Compile `engine/firewall/securegate_configd.go` and run `os/iso-builder/build-iso.sh` on a Debian 12 host with root privileges to generate `ITN-SecureGate-OS-1.0.iso`.

---

## 12. Milestone 1 Implementation Status

| Deliverable | Status | Location |
|---|---|---|
| Technical Architecture & API Spec | Implemented | `/documentation/architecture/SYSTEM_ARCHITECTURE.md` |
| SQL Database Schema (PostgreSQL/SQLite) | Implemented | `/database/schemas/001_initial_schema.sql` |
| Debian ISO Builder & Appliance Installer | Implemented (Build scripts ready for Debian host) | `/os/iso-builder/build-iso.sh`, `/os/installer/` |
| `securegate-configd` (Go Daemon + TS Engine) | Implemented | `/engine/firewall/securegate_configd.go`, `/engine/firewall/nftables_compiler.ts` |
| Transactional Store, RBAC, & REST API | Implemented | `/management/`, `/server.ts` |
| Provider-Independent AI Assistant (NVIDIA NIM + Gemini) | Implemented | `/ai/` |
| Sophos SFOS-Inspired Web Portal | Implemented | `/src/` |
| Physical Bootable ISO Binary (`ITN-SecureGate-OS-1.0.iso`) | Requires Debian Build Host | Generated by running `build-iso.sh` |
