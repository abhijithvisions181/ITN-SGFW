-- ITN SecureGate OS — Core Relational Database Schema (PostgreSQL / SQLite Compatible)
-- Developed by INTERTECHNEEDS

CREATE TABLE IF NOT EXISTS roles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  permissions_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  email TEXT NOT NULL,
  role_id TEXT NOT NULL REFERENCES roles(id),
  password_hash TEXT NOT NULL,
  mfa_enabled INTEGER NOT NULL DEFAULT 0,
  mfa_secret_enc TEXT,
  is_active INTEGER NOT NULL DEFAULT 1,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  last_login_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS security_zones (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  zone_type TEXT NOT NULL CHECK (zone_type IN ('WAN', 'LAN', 'DMZ', 'VPN', 'CUSTOM')),
  description TEXT NOT NULL DEFAULT '',
  allow_device_management INTEGER NOT NULL DEFAULT 0,
  allow_ssh INTEGER NOT NULL DEFAULT 0,
  allow_ping INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS network_interfaces (
  id TEXT PRIMARY KEY,
  linux_name TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  zone_id TEXT NOT NULL REFERENCES security_zones(id),
  nic_type TEXT NOT NULL CHECK (nic_type IN ('ETHERNET', 'VLAN', 'BRIDGE', 'BOND', 'PPPOE', 'SFP_PLUS')),
  driver TEXT NOT NULL DEFAULT 'unknown',
  mac_address TEXT NOT NULL,
  address_mode TEXT NOT NULL CHECK (address_mode IN ('STATIC', 'DHCP', 'PPPOE')),
  ipv4_cidr TEXT,
  ipv6_cidr TEXT,
  gateway_v4 TEXT,
  mtu INTEGER NOT NULL DEFAULT 1500,
  link_speed_mbps INTEGER NOT NULL DEFAULT 1000,
  admin_up INTEGER NOT NULL DEFAULT 1,
  link_up INTEGER NOT NULL DEFAULT 1,
  vlan_id INTEGER,
  parent_interface TEXT
);

CREATE TABLE IF NOT EXISTS network_objects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  object_type TEXT NOT NULL CHECK (object_type IN ('HOST', 'SUBNET', 'IP_RANGE', 'FQDN', 'GROUP')),
  value TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS service_objects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  protocol TEXT NOT NULL CHECK (protocol IN ('TCP', 'UDP', 'TCP_UDP', 'ICMP', 'ANY')),
  src_port_range TEXT DEFAULT '1:65535',
  dst_port_range TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS firewall_rules (
  id TEXT PRIMARY KEY,
  priority INTEGER NOT NULL,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  ip_family TEXT NOT NULL DEFAULT 'ipv4' CHECK (ip_family IN ('ipv4', 'ipv6', 'inet')),
  src_zone TEXT NOT NULL,
  dst_zone TEXT NOT NULL,
  src_network TEXT NOT NULL,
  dst_network TEXT NOT NULL,
  service TEXT NOT NULL,
  applications TEXT NOT NULL DEFAULT 'Any',
  schedule TEXT NOT NULL DEFAULT 'Always',
  action TEXT NOT NULL CHECK (action IN ('ACCEPT', 'DROP', 'REJECT')),
  log_traffic INTEGER NOT NULL DEFAULT 1,
  ips_policy TEXT NOT NULL DEFAULT 'None',
  web_policy TEXT NOT NULL DEFAULT 'None',
  tls_inspection_policy TEXT NOT NULL DEFAULT 'None',
  av_policy TEXT NOT NULL DEFAULT 'None',
  hit_count INTEGER NOT NULL DEFAULT 0,
  bytes_count INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS nat_rules (
  id TEXT PRIMARY KEY,
  priority INTEGER NOT NULL,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  nat_type TEXT NOT NULL CHECK (nat_type IN ('SNAT', 'DNAT', 'MASQUERADE', 'ONE_TO_ONE', 'PORT_FORWARD')),
  orig_src TEXT NOT NULL,
  orig_dst TEXT NOT NULL,
  orig_service TEXT NOT NULL,
  translated_src TEXT,
  translated_dst TEXT,
  translated_port TEXT,
  outbound_interface TEXT,
  nat_loopback INTEGER NOT NULL DEFAULT 0,
  log_nat INTEGER NOT NULL DEFAULT 1,
  hit_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS static_routes (
  id TEXT PRIMARY KEY,
  destination_cidr TEXT NOT NULL,
  gateway TEXT NOT NULL,
  interface_name TEXT NOT NULL,
  metric INTEGER NOT NULL DEFAULT 10,
  routing_table TEXT NOT NULL DEFAULT 'main',
  enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS wan_gateways (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  interface_name TEXT NOT NULL,
  gateway_ip TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('ACTIVE', 'BACKUP')),
  weight INTEGER NOT NULL DEFAULT 1,
  probe_target TEXT NOT NULL DEFAULT '1.1.1.1',
  health_state TEXT NOT NULL DEFAULT 'ONLINE',
  latency_ms REAL NOT NULL DEFAULT 0,
  packet_loss_pct REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS dhcp_scopes (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  interface_name TEXT NOT NULL,
  subnet_cidr TEXT NOT NULL,
  range_start TEXT NOT NULL,
  range_end TEXT NOT NULL,
  gateway TEXT NOT NULL,
  dns_servers TEXT NOT NULL,
  lease_seconds INTEGER NOT NULL DEFAULT 86400,
  enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS vpn_ipsec_tunnels (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  ike_version TEXT NOT NULL CHECK (ike_version IN ('IKEv1', 'IKEv2')),
  local_gateway TEXT NOT NULL,
  remote_gateway TEXT NOT NULL,
  local_subnets TEXT NOT NULL,
  remote_subnets TEXT NOT NULL,
  auth_method TEXT NOT NULL CHECK (auth_method IN ('PSK', 'CERT')),
  dpd_action TEXT NOT NULL DEFAULT 'restart',
  status TEXT NOT NULL DEFAULT 'DISCONNECTED',
  enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS config_revisions (
  id TEXT PRIMARY KEY,
  revision_number INTEGER NOT NULL UNIQUE,
  actor TEXT NOT NULL,
  summary TEXT NOT NULL,
  sha256_digest TEXT NOT NULL,
  snapshot_json TEXT NOT NULL,
  nftables_rendered TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ai_proposals (
  id TEXT PRIMARY KEY,
  requested_by TEXT NOT NULL,
  provider TEXT NOT NULL,
  prompt_text TEXT NOT NULL,
  intent_summary TEXT NOT NULL,
  risk_level TEXT NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  action_type TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  nftables_diff TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING_APPROVAL', 'APPROVED_APPLIED', 'REJECTED', 'ROLLED_BACK')),
  approved_by TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  actor TEXT NOT NULL,
  role TEXT NOT NULL,
  source_ip TEXT NOT NULL,
  category TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'DENIED', 'FAILED', 'ROLLED_BACK')),
  details TEXT NOT NULL
);
