// ITN SecureGate OS — securegate-configd (Linux Control Plane Daemon in Go)
// Manages socket group RBAC, strict service-specific pre/post validation, atomic file writes,
// kernel VLAN/route/tc reconciliation, full transactional rollback, and allowlisted systemd reloads.
// Zero shell invocation. Developed by INTERTECHNEEDS.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	activeNftPath = "/etc/nftables.conf"
	backupDir     = "/var/lib/securegate/snapshots"
	managedVlanDB = "/var/lib/securegate/managed-vlans.json"
)

var (
	reIfaceName = regexp.MustCompile(`^[a-zA-Z0-9._-]{2,15}$`)
	reIpv4Cidr  = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$`)
	reSafeSlug  = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
)

type configTargetSpec struct {
	Path      string
	Unit      string
	Validator string
	Mode      os.FileMode
	Required  bool
}

var allowlistedTargets = map[string]configTargetSpec{
	"frr":               {Path: "/etc/frr/frr.conf", Unit: "frr", Validator: "frr", Mode: 0644, Required: false},
	"kea_dhcp4":         {Path: "/etc/kea/kea-dhcp4.conf", Unit: "kea-dhcp4-server", Validator: "kea", Mode: 0644, Required: true},
	"unbound":           {Path: "/etc/unbound/unbound.conf", Unit: "unbound", Validator: "unbound", Mode: 0644, Required: true},
	"suricata_yaml":     {Path: "/etc/suricata/suricata.yaml", Unit: "suricata", Validator: "suricata", Mode: 0644, Required: false},
	"suricata_rules":    {Path: "/var/lib/suricata/rules/securegate-custom.rules", Unit: "suricata", Validator: "suricata", Mode: 0644, Required: false},
	"suricata_defaults": {Path: "/etc/default/suricata", Unit: "suricata", Validator: "", Mode: 0644, Required: false},
	"clamav":            {Path: "/etc/clamav/clamd.conf", Unit: "clamav-daemon", Validator: "", Mode: 0644, Required: false},
	"cicap":             {Path: "/etc/c-icap/c-icap.conf", Unit: "c-icap", Validator: "", Mode: 0644, Required: false},
	"squidclamav":       {Path: "/etc/squidclamav.conf", Unit: "c-icap", Validator: "", Mode: 0644, Required: false},
	"squid_tls_app":     {Path: "/etc/squid/conf.d/securegate-tls-app.conf", Unit: "squid", Validator: "squid", Mode: 0644, Required: false},
	"swanctl":           {Path: "/etc/swanctl/swanctl.conf", Unit: "strongswan", Validator: "", Mode: 0600, Required: false},
	"openvpn":           {Path: "/etc/openvpn/server/server.conf", Unit: "openvpn-server@server", Validator: "", Mode: 0600, Required: false},
	"wireguard":         {Path: "/etc/wireguard/wg0.conf", Unit: "wg-quick@wg0", Validator: "", Mode: 0600, Required: false},
	"keepalived":        {Path: "/etc/keepalived/keepalived.conf", Unit: "keepalived", Validator: "keepalived", Mode: 0644, Required: false},
	"interfaces_cfg":    {Path: "/etc/network/interfaces.d/securegate-ifaces.conf", Unit: "", Validator: "", Mode: 0644, Required: true},
}

func resolveTargetSpec(key string) (configTargetSpec, bool) {
	if spec, ok := allowlistedTargets[key]; ok {
		return spec, true
	}
	if strings.HasPrefix(key, "rpz_") {
		slug := strings.TrimPrefix(key, "rpz_")
		if reSafeSlug.MatchString(slug) {
			return configTargetSpec{
				Path:     "/var/lib/unbound/rpz/" + slug + ".rpz",
				Unit:     "unbound",
				Mode:     0644,
				Required: true,
			}, true
		}
	}
	if strings.HasPrefix(key, "webcat_") {
		slug := strings.TrimPrefix(key, "webcat_")
		if reSafeSlug.MatchString(slug) {
			return configTargetSpec{
				Path:     "/etc/squid/categories/" + slug + ".domains",
				Unit:     "squid",
				Mode:     0644,
				Required: false,
			}, true
		}
	}
	return configTargetSpec{}, false
}

type ApplyRequest struct {
	RevisionID string `json:"revision_id"`
	Actor      string `json:"actor"`
	NftScript  string `json:"nft_script"`
}

type VlanSpec struct {
	ParentInterface string `json:"parent_interface"`
	VlanID          int    `json:"vlan_id"`
	LinuxName       string `json:"linux_name"`
	Ipv4Cidr        string `json:"ipv4_cidr"`
	AdminUp         bool   `json:"admin_up"`
}

type RouteSpec struct {
	DestinationCidr string `json:"destination_cidr"`
	Gateway         string `json:"gateway"`
	InterfaceName   string `json:"interface_name"`
	Metric          int    `json:"metric"`
}

type QosSpec struct {
	InterfaceName  string  `json:"interface_name"`
	GuaranteedMbps float64 `json:"guaranteed_mbps"`
	CeilingMbps    float64 `json:"ceiling_mbps"`
	PriorityClass  int     `json:"priority_class"`
	Fwmark         int     `json:"fwmark"`
}

type IfaceSpec struct {
	LinuxName string `json:"linux_name"`
	NicType   string `json:"nic_type"`
	Ipv4Cidr  string `json:"ipv4_cidr"`
	Mtu       int    `json:"mtu"`
	AdminUp   bool   `json:"admin_up"`
}

type ApplyBundleRequest struct {
	RevisionID       string            `json:"revision_id"`
	Actor            string            `json:"actor"`
	NftScript        string            `json:"nft_script"`
	Configs          map[string]string `json:"configs"`
	Interfaces       []IfaceSpec       `json:"interfaces,omitempty"`
	Vlans            []VlanSpec        `json:"vlans"`
	Routes           []RouteSpec       `json:"routes"`
	Qos              []QosSpec         `json:"qos"`
	HaEnabled        bool              `json:"ha_enabled"`
	OpenVpnEnabled   bool              `json:"openvpn_enabled"`
	WireguardEnabled bool              `json:"wireguard_enabled"`
}

type ApplyResponse struct {
	Success         bool     `json:"success"`
	RevisionID      string   `json:"revision_id"`
	Digest          string   `json:"digest"`
	RolledBack      bool     `json:"rolled_back"`
	AppliedServices []string `json:"applied_services,omitempty"`
	FailedTargets   []string `json:"failed_targets,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
	Message         string   `json:"message"`
}

type fileBackup struct {
	Path    string
	Existed bool
	Content []byte
	Mode    os.FileMode
}

var applyMutex sync.Mutex

func findBinary(candidates ...string) string {
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func validateIpv4(addr string) bool {
	if !reIpv4Cidr.MatchString(addr) {
		return false
	}
	parts := strings.Split(addr, "/")
	octets := strings.Split(parts[0], ".")
	if len(octets) != 4 {
		return false
	}
	for _, o := range octets {
		n, err := strconv.Atoi(o)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	if len(parts) == 2 {
		p, err := strconv.Atoi(parts[1])
		if err != nil || p < 0 || p > 32 {
			return false
		}
	}
	return true
}

func validateBundleInputs(req *ApplyBundleRequest) error {
	for _, ifc := range req.Interfaces {
		if !reIfaceName.MatchString(ifc.LinuxName) {
			return fmt.Errorf("invalid interface name: %s", ifc.LinuxName)
		}
		if ifc.Ipv4Cidr != "" && (!validateIpv4(ifc.Ipv4Cidr) || !strings.Contains(ifc.Ipv4Cidr, "/")) {
			return fmt.Errorf("invalid IPv4 CIDR on interface %s: %s", ifc.LinuxName, ifc.Ipv4Cidr)
		}
		if ifc.Mtu != 0 && (ifc.Mtu < 576 || ifc.Mtu > 9000) {
			return fmt.Errorf("invalid MTU %d on interface %s", ifc.Mtu, ifc.LinuxName)
		}
	}
	for _, v := range req.Vlans {
		if v.VlanID < 2 || v.VlanID > 4094 {
			return fmt.Errorf("invalid VLAN ID %d for %s (must be 2-4094)", v.VlanID, v.LinuxName)
		}
		if !reIfaceName.MatchString(v.ParentInterface) || !reIfaceName.MatchString(v.LinuxName) {
			return fmt.Errorf("invalid interface name in VLAN spec: %s / %s", v.ParentInterface, v.LinuxName)
		}
		if !validateIpv4(v.Ipv4Cidr) || !strings.Contains(v.Ipv4Cidr, "/") {
			return fmt.Errorf("invalid IPv4 CIDR in VLAN %s: %s", v.LinuxName, v.Ipv4Cidr)
		}
	}
	for _, rt := range req.Routes {
		if !validateIpv4(rt.DestinationCidr) || !validateIpv4(rt.Gateway) || !reIfaceName.MatchString(rt.InterfaceName) {
			return fmt.Errorf("invalid static route spec: %s via %s dev %s", rt.DestinationCidr, rt.Gateway, rt.InterfaceName)
		}
		if rt.Metric < 0 || rt.Metric > 65535 {
			return fmt.Errorf("invalid route metric %d for %s", rt.Metric, rt.DestinationCidr)
		}
	}
	for _, q := range req.Qos {
		if !reIfaceName.MatchString(q.InterfaceName) {
			return fmt.Errorf("invalid QoS egress interface: %s", q.InterfaceName)
		}
		if q.GuaranteedMbps <= 0 || q.CeilingMbps < q.GuaranteedMbps || q.PriorityClass < 1 || q.PriorityClass > 8 {
			return fmt.Errorf("invalid QoS rates/priority on %s: %.1f/%.1f Mbps prio %d", q.InterfaceName, q.GuaranteedMbps, q.CeilingMbps, q.PriorityClass)
		}
	}
	for key, content := range req.Configs {
		spec, ok := resolveTargetSpec(key)
		if !ok {
			return fmt.Errorf("disallowed configuration key: %s", key)
		}
		if spec.Validator == "kea" {
			var js interface{}
			if err := json.Unmarshal([]byte(content), &js); err != nil {
				return fmt.Errorf("Kea DHCP4 JSON validation failed: %w", err)
			}
		}
	}
	return nil
}

func validateNftSyntax(script string) error {
	tmpFile, err := os.CreateTemp("", "securegate-nft-*.conf")
	if err != nil {
		return err
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.WriteString(script); err != nil {
		return err
	}
	_ = tmpFile.Close()

	nftBin := findBinary("/usr/sbin/nft", "/sbin/nft")
	if nftBin == "" {
		return errors.New("nft binary not found on host")
	}

	cmd := exec.Command(nftBin, "-c", "-f", tmpFile.Name())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nftables validation failed: %s", strings.TrimSpace(stderr.String()))
	}
	return nil
}

func validateServiceFileBinary(validator string, filePath string, req *ApplyBundleRequest) error {
	switch validator {
	case "kea":
		if bin := findBinary("/usr/sbin/kea-dhcp4", "/sbin/kea-dhcp4"); bin != "" {
			cmd := exec.Command(bin, "-t", filePath)
			var out bytes.Buffer
			cmd.Stderr = &out
			cmd.Stdout = &out
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("kea-dhcp4 -t failed: %s", strings.TrimSpace(out.String()))
			}
		}
	case "unbound":
		if bin := findBinary("/usr/sbin/unbound-checkconf", "/sbin/unbound-checkconf"); bin != "" {
			cmd := exec.Command(bin, filePath)
			var out bytes.Buffer
			cmd.Stderr = &out
			cmd.Stdout = &out
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("unbound-checkconf failed: %s", strings.TrimSpace(out.String()))
			}
		}
	case "suricata":
		if bin := findBinary("/usr/bin/suricata", "/usr/sbin/suricata"); bin != "" {
			cmd := exec.Command(bin, "-T", "-c", "/etc/suricata/suricata.yaml")
			var out bytes.Buffer
			cmd.Stderr = &out
			cmd.Stdout = &out
			if err := cmd.Run(); err != nil {
				msg := strings.TrimSpace(out.String())
				if len(msg) > 600 {
					msg = msg[:600] + "... (truncated)"
				}
				return fmt.Errorf("suricata -T failed: %s", msg)
			}
		}
	case "squid":
		if bin := findBinary("/usr/sbin/squid", "/sbin/squid"); bin != "" {
			cmd := exec.Command(bin, "-k", "parse")
			var out bytes.Buffer
			cmd.Stderr = &out
			cmd.Stdout = &out
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("squid -k parse failed: %s", strings.TrimSpace(out.String()))
			}
		}
	case "keepalived":
		if req.HaEnabled {
			if bin := findBinary("/usr/sbin/keepalived", "/sbin/keepalived"); bin != "" {
				cmd := exec.Command(bin, "-t", "-f", filePath)
				var out bytes.Buffer
				cmd.Stderr = &out
				cmd.Stdout = &out
				if err := cmd.Run(); err != nil {
					return fmt.Errorf("keepalived -t failed: %s", strings.TrimSpace(out.String()))
				}
			}
		}
	}
	return nil
}

func snapshotActiveNft() (string, error) {
	if err := os.MkdirAll(backupDir, 0750); err != nil {
		return "", err
	}
	data, err := os.ReadFile(activeNftPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	snapPath := filepath.Join(backupDir, fmt.Sprintf("nft-%d.conf", time.Now().UnixNano()))
	if err := os.WriteFile(snapPath, data, 0640); err != nil {
		return "", err
	}
	return snapPath, nil
}

func snapshotManagedFiles(keys map[string]string) ([]fileBackup, error) {
	backups := make([]fileBackup, 0, len(keys))
	for key := range keys {
		spec, ok := resolveTargetSpec(key)
		if !ok {
			continue
		}
		data, err := os.ReadFile(spec.Path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				backups = append(backups, fileBackup{Path: spec.Path, Existed: false, Mode: spec.Mode})
				continue
			}
			return nil, err
		}
		backups = append(backups, fileBackup{Path: spec.Path, Existed: true, Content: data, Mode: spec.Mode})
	}
	return backups, nil
}

func restoreManagedFiles(backups []fileBackup) error {
	var firstErr error
	for _, b := range backups {
		if !b.Existed {
			if err := os.Remove(b.Path); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := writeFileAtomic(b.Path, string(b.Content), b.Mode); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func writeFileAtomic(targetPath, content string, mode os.FileMode) error {
	dirMode := os.FileMode(0755)
	if mode == 0600 {
		dirMode = 0750
	}
	if err := os.MkdirAll(filepath.Dir(targetPath), dirMode); err != nil {
		return err
	}
	_ = os.Chmod(filepath.Dir(targetPath), dirMode)
	tmpPath := targetPath + ".staging"
	if err := os.WriteFile(tmpPath, []byte(content), mode); err != nil {
		return err
	}
	_ = os.Chmod(tmpPath, mode)
	return os.Rename(tmpPath, targetPath)
}

func chownIfUserExists(path string, userName string) {
	u, err := user.Lookup(userName)
	if err != nil {
		return
	}
	uid, uErr := strconv.Atoi(u.Uid)
	gid, gErr := strconv.Atoi(u.Gid)
	if uErr == nil && gErr == nil {
		_ = os.Chown(path, uid, gid)
	}
}

func ensureServiceRuntimeDeps(req *ApplyBundleRequest) []string {
	warnings := []string{}

	// Ensure IPv4 forwarding is enabled in kernel for routing across LAN/VLAN/WAN
	_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0644)

	// Kea DHCPv4 runtime directories & lease files (Kea drops privileges to _kea on Debian/Ubuntu)
	for _, dir := range []string{"/var/lib/kea", "/run/kea"} {
		_ = os.MkdirAll(dir, 0755)
		chownIfUserExists(dir, "_kea")
	}
	for _, leaseFile := range []string{"/var/lib/kea/kea-leases4.csv", "/var/lib/kea/kea-leases4.csv.2"} {
		if _, err := os.Stat(leaseFile); err == nil {
			chownIfUserExists(leaseFile, "_kea")
		}
	}
	_ = os.Chmod("/etc/kea", 0755)

	// Suricata log, runtime PID & rules directories + baseline suricata.rules placeholder if suricata-update hasn't run yet
	_ = os.MkdirAll("/run/suricata", 0755)
	_ = os.Chmod("/run/suricata", 0755)
	chownIfUserExists("/run/suricata", "suricata")
	_ = os.MkdirAll("/var/log/securegate/suricata", 0755)
	_ = os.Chmod("/var/log/securegate", 0755)
	_ = os.Chmod("/var/log/securegate/suricata", 0755)
	chownIfUserExists("/var/log/securegate/suricata", "suricata")
	_ = os.MkdirAll("/var/lib/suricata/rules", 0755)
	_ = os.Chmod("/var/lib/suricata", 0755)
	_ = os.Chmod("/var/lib/suricata/rules", 0755)
	chownIfUserExists("/var/lib/suricata/rules", "suricata")
	baseRulesPath := "/var/lib/suricata/rules/suricata.rules"
	if _, err := os.Stat(baseRulesPath); errors.Is(err, os.ErrNotExist) {
		_ = os.WriteFile(baseRulesPath, []byte("# Placeholder created by securegate-configd until suricata-update populates rules\n"), 0644)
	}
	if suriDefaults, hasDefaults := req.Configs["suricata_defaults"]; hasDefaults {
		if bin := findBinary("/usr/bin/suricata", "/usr/sbin/suricata"); bin != "" {
			modeFlag := "--af-packet"
			if strings.Contains(suriDefaults, "LISTENMODE=nfqueue") {
				modeFlag = "-q 0 -q 1 -q 2 -q 3"
			}
			dropInDir := "/etc/systemd/system/suricata.service.d"
			dropInPath := filepath.Join(dropInDir, "securegate.conf")
			desiredDropIn := fmt.Sprintf("[Service]\nExecStart=\nExecStart=%s -D %s -c /etc/suricata/suricata.yaml --pidfile /run/suricata/suricata.pid\n", bin, modeFlag)
			existingDropIn, readErr := os.ReadFile(dropInPath)
			if readErr != nil || string(existingDropIn) != desiredDropIn {
				if writeErr := writeFileAtomic(dropInPath, desiredDropIn, 0644); writeErr == nil {
					if systemctlBin := findBinary("/bin/systemctl", "/usr/bin/systemctl"); systemctlBin != "" {
						_ = exec.Command(systemctlBin, "daemon-reload").Run()
					}
				}
			}
		}
	}

	// Unbound RPZ directory permissions
	_ = os.MkdirAll("/var/lib/unbound/rpz", 0755)
	_ = os.Chmod("/var/lib/unbound", 0755)
	_ = os.Chmod("/var/lib/unbound/rpz", 0755)
	chownIfUserExists("/var/lib/unbound", "unbound")
	chownIfUserExists("/var/lib/unbound/rpz", "unbound")

	// ClamAV & c-icap runtime directories
	_ = os.MkdirAll("/var/log/securegate/clamav", 0755)
	_ = os.Chmod("/var/log/securegate/clamav", 0755)
	chownIfUserExists("/var/log/securegate/clamav", "clamav")
	_ = os.MkdirAll("/run/c-icap", 0755)
	_ = os.MkdirAll("/var/run/c-icap", 0755)

	// Ubuntu 26.04 compatibility: squidclamav package is replaced by libc-icap-mod-virus-scan (virus_scan.so)
	if cicapCfg, hasCicap := req.Configs["cicap"]; hasCicap && strings.Contains(cicapCfg, "squidclamav.so") {
		if _, err := os.Stat("/usr/lib/x86_64-linux-gnu/c_icap/squidclamav.so"); errors.Is(err, os.ErrNotExist) {
			if _, vsErr := os.Stat("/usr/lib/x86_64-linux-gnu/c_icap/virus_scan.so"); vsErr == nil {
				adapted := strings.ReplaceAll(cicapCfg, "Service squidclamav squidclamav.so", "Service antivirus virus_scan.so")
				_ = writeFileAtomic("/etc/c-icap/c-icap.conf", adapted, 0644)
				warnings = append(warnings, "c-icap: squidclamav.so not installed; adapted to virus_scan.so")
			}
		}
	}

	// Squid SSL-Bump cert DB initialization when TLS inspection is enabled
	if squidCfg, hasSquid := req.Configs["squid_tls_app"]; hasSquid && strings.Contains(squidCfg, "security_file_certgen") {
		sslDbDir := "/var/spool/squid/ssl_db"
		if _, err := os.Stat(sslDbDir); errors.Is(err, os.ErrNotExist) {
			if certgen := findBinary("/usr/lib/squid/security_file_certgen", "/usr/lib64/squid/security_file_certgen"); certgen != "" {
				_ = os.MkdirAll("/var/spool/squid", 0755)
				if initErr := runCmdChecked(certgen, "-c", "-s", sslDbDir, "-M", "16MB"); initErr == nil {
					chownIfUserExists(sslDbDir, "proxy")
				}
			}
		}
	}

	return warnings
}

func applyAtomicNft(script string) error {
	if err := writeFileAtomic(activeNftPath, script, 0640); err != nil {
		return err
	}
	nftBin := findBinary("/usr/sbin/nft", "/sbin/nft")
	if nftBin == "" {
		return errors.New("nft binary not found")
	}
	cmd := exec.Command(nftBin, "-f", activeNftPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("atomic nft apply failed: %s", strings.TrimSpace(stderr.String()))
	}
	return nil
}

func loadPreviousManagedVlans() []VlanSpec {
	data, err := os.ReadFile(managedVlanDB)
	if err != nil {
		return nil
	}
	var vlans []VlanSpec
	_ = json.Unmarshal(data, &vlans)
	return vlans
}

func saveManagedVlans(vlans []VlanSpec) error {
	_ = os.MkdirAll(filepath.Dir(managedVlanDB), 0750)
	b, _ := json.Marshal(vlans)
	return writeFileAtomic(managedVlanDB, string(b), 0640)
}

func runCmdChecked(bin string, args ...string) error {
	cmd := exec.Command(bin, args...)
	var out bytes.Buffer
	cmd.Stderr = &out
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s failed: %w (%s)", bin, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}

func captureCurrentRoutes() ([]byte, error) {
	ipBin := findBinary("/sbin/ip", "/usr/sbin/ip")
	if ipBin == "" {
		return nil, nil
	}
	cmd := exec.Command(ipBin, "route", "save")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func restoreSavedRoutes(saved []byte) error {
	if len(saved) == 0 {
		return nil
	}
	ipBin := findBinary("/sbin/ip", "/usr/sbin/ip")
	if ipBin == "" {
		return nil
	}
	cmd := exec.Command(ipBin, "route", "restore")
	cmd.Stdin = bytes.NewReader(saved)
	return cmd.Run()
}

func applyNetworkPrimitivesStrict(req *ApplyBundleRequest) ([]string, error) {
	ipBin := findBinary("/sbin/ip", "/usr/sbin/ip")
	tcBin := findBinary("/sbin/tc", "/usr/sbin/tc")
	if ipBin == "" {
		return nil, errors.New("iproute2 (ip) binary unavailable on host")
	}

	applied := []string{}

	// 0. Ensure physical/bridge/bond interfaces are UP and apply explicitly configured IPs
	for _, ifc := range req.Interfaces {
		if ifc.NicType == "VLAN" {
			continue
		}
		if ifc.NicType == "BRIDGE" && exec.Command(ipBin, "link", "show", "dev", ifc.LinuxName).Run() != nil {
			if err := runCmdChecked(ipBin, "link", "add", "name", ifc.LinuxName, "type", "bridge"); err != nil {
				return applied, err
			}
		} else if ifc.NicType == "BOND" && exec.Command(ipBin, "link", "show", "dev", ifc.LinuxName).Run() != nil {
			if err := runCmdChecked(ipBin, "link", "add", "name", ifc.LinuxName, "type", "bond", "mode", "802.3ad"); err != nil {
				return applied, err
			}
		}
		if exec.Command(ipBin, "link", "show", "dev", ifc.LinuxName).Run() != nil {
			continue
		}
		if ifc.Mtu >= 576 {
			_ = runCmdChecked(ipBin, "link", "set", "dev", ifc.LinuxName, "mtu", strconv.Itoa(ifc.Mtu))
		}
		if ifc.Ipv4Cidr != "" {
			if err := runCmdChecked(ipBin, "addr", "replace", ifc.Ipv4Cidr, "dev", ifc.LinuxName); err != nil {
				return applied, err
			}
		}
		if ifc.AdminUp {
			if err := runCmdChecked(ipBin, "link", "set", "dev", ifc.LinuxName, "up"); err != nil {
				return applied, err
			}
		}
		applied = append(applied, "iface:"+ifc.LinuxName)
	}

	prevVlans := loadPreviousManagedVlans()
	desiredMap := map[string]VlanSpec{}
	for _, v := range req.Vlans {
		desiredMap[v.LinuxName] = v
	}

	// 1. Delete managed VLANs removed from state
	for _, oldV := range prevVlans {
		if _, keep := desiredMap[oldV.LinuxName]; !keep && reIfaceName.MatchString(oldV.LinuxName) {
			if err := exec.Command(ipBin, "link", "show", "dev", oldV.LinuxName).Run(); err == nil {
				if delErr := runCmdChecked(ipBin, "link", "del", "dev", oldV.LinuxName); delErr != nil {
					return applied, fmt.Errorf("failed deleting removed VLAN %s: %w", oldV.LinuxName, delErr)
				}
				applied = append(applied, "vlan-del:"+oldV.LinuxName)
			}
		}
	}

	// 2. Create or update desired 802.1Q VLANs (ensure parent NIC is UP first!)
	for _, v := range req.Vlans {
		if v.AdminUp {
			_ = runCmdChecked(ipBin, "link", "set", "dev", v.ParentInterface, "up")
		}
		exists := exec.Command(ipBin, "link", "show", "dev", v.LinuxName).Run() == nil
		if !exists {
			if err := runCmdChecked(ipBin, "link", "add", "link", v.ParentInterface, "name", v.LinuxName, "type", "vlan", "id", strconv.Itoa(v.VlanID)); err != nil {
				return applied, err
			}
		}
		if err := runCmdChecked(ipBin, "addr", "replace", v.Ipv4Cidr, "dev", v.LinuxName); err != nil {
			return applied, err
		}
		linkState := "up"
		if !v.AdminUp {
			linkState = "down"
		}
		if err := runCmdChecked(ipBin, "link", "set", "dev", v.LinuxName, linkState); err != nil {
			return applied, err
		}
		applied = append(applied, "vlan:"+v.LinuxName)
	}
	_ = saveManagedVlans(req.Vlans)

	// 3. Apply Static & Multi-WAN Routes
	for _, rt := range req.Routes {
		metric := rt.Metric
		if metric < 1 || metric > 65535 {
			metric = 10
		}
		if err := runCmdChecked(ipBin, "route", "replace", rt.DestinationCidr, "via", rt.Gateway, "dev", rt.InterfaceName, "metric", strconv.Itoa(metric)); err != nil {
			return applied, err
		}
		applied = append(applied, "route:"+rt.DestinationCidr)
	}

	// 4. Apply tc HTB root qdisc, classes, and fwmark filters
	if tcBin != "" {
		affectedDevs := map[string]bool{}
		for _, q := range req.Qos {
			affectedDevs[q.InterfaceName] = true
		}
		for dev := range affectedDevs {
			_ = exec.Command(tcBin, "qdisc", "del", "dev", dev, "root").Run()
			if err := runCmdChecked(tcBin, "qdisc", "add", "dev", dev, "root", "handle", "1:", "htb", "default", "30"); err != nil {
				return applied, err
			}
			if err := runCmdChecked(tcBin, "class", "replace", "dev", dev, "parent", "1:", "classid", "1:1", "htb", "rate", "1000mbit", "ceil", "1000mbit"); err != nil {
				return applied, err
			}
		}
		for idx, q := range req.Qos {
			classNum := 10 + idx
			classID := fmt.Sprintf("1:%d", classNum)
			rate := fmt.Sprintf("%.0fmbit", q.GuaranteedMbps)
			ceil := fmt.Sprintf("%.0fmbit", q.CeilingMbps)
			prio := strconv.Itoa(q.PriorityClass)
			if err := runCmdChecked(tcBin, "class", "replace", "dev", q.InterfaceName, "parent", "1:1", "classid", classID, "htb", "rate", rate, "ceil", ceil, "prio", prio); err != nil {
				return applied, err
			}
			if q.Fwmark > 0 {
				markHex := fmt.Sprintf("0x%x", q.Fwmark)
				if err := runCmdChecked(tcBin, "filter", "replace", "dev", q.InterfaceName, "protocol", "ip", "parent", "1:", "prio", prio, "handle", markHex, "fw", "flowid", classID); err != nil {
					return applied, err
				}
			}
			applied = append(applied, "qos:"+q.InterfaceName+":"+classID)
		}
	}

	return applied, nil
}

func rollbackNetworkPrimitives(prevVlans []VlanSpec, desiredVlans []VlanSpec, savedRoutes []byte, qosDevs []string) {
	ipBin := findBinary("/sbin/ip", "/usr/sbin/ip")
	tcBin := findBinary("/sbin/tc", "/usr/sbin/tc")
	if ipBin != "" {
		prevMap := map[string]bool{}
		for _, v := range prevVlans {
			prevMap[v.LinuxName] = true
		}
		for _, v := range desiredVlans {
			if !prevMap[v.LinuxName] {
				_ = exec.Command(ipBin, "link", "del", "dev", v.LinuxName).Run()
			}
		}
		for _, v := range prevVlans {
			_ = exec.Command(ipBin, "link", "add", "link", v.ParentInterface, "name", v.LinuxName, "type", "vlan", "id", strconv.Itoa(v.VlanID)).Run()
			_ = exec.Command(ipBin, "addr", "replace", v.Ipv4Cidr, "dev", v.LinuxName).Run()
			if v.AdminUp {
				_ = exec.Command(ipBin, "link", "set", "dev", v.LinuxName, "up").Run()
			}
		}
		_ = saveManagedVlans(prevVlans)
		_ = restoreSavedRoutes(savedRoutes)
	}
	if tcBin != "" {
		for _, dev := range qosDevs {
			_ = exec.Command(tcBin, "qdisc", "del", "dev", dev, "root").Run()
		}
	}
}

func reloadAllowlistedUnitsStrict(units map[string]bool, req *ApplyBundleRequest) ([]string, []string, error) {
	systemctlBin := findBinary("/bin/systemctl", "/usr/bin/systemctl")
	if systemctlBin == "" {
		return nil, []string{"systemctl"}, errors.New("systemctl binary not found")
	}

	reloaded := []string{}
	failed := []string{}

	// Ensure disabled optional services are cleanly stopped rather than failing reload
	if !req.HaEnabled {
		_ = exec.Command(systemctlBin, "stop", "keepalived").Run()
		delete(units, "keepalived")
	}
	if !req.OpenVpnEnabled {
		_ = exec.Command(systemctlBin, "stop", "openvpn-server@server").Run()
		delete(units, "openvpn-server@server")
	}
	if !req.WireguardEnabled {
		_ = exec.Command(systemctlBin, "stop", "wg-quick@wg0").Run()
		delete(units, "wg-quick@wg0")
	}

	// Restart required/core fast units first (kea-dhcp4-server, unbound) before optional slow units (suricata, squid, clamav)
	orderedUnits := make([]string, 0, len(units))
	for unit := range units {
		if unit == "kea-dhcp4-server" || unit == "unbound" {
			orderedUnits = append(orderedUnits, unit)
		}
	}
	for unit := range units {
		if unit != "kea-dhcp4-server" && unit != "unbound" {
			orderedUnits = append(orderedUnits, unit)
		}
	}

	for _, unit := range orderedUnits {
		if unit == "" {
			continue
		}
		allowed := false
		isRequired := false
		for _, spec := range allowlistedTargets {
			if spec.Unit == unit {
				allowed = true
				if spec.Required {
					isRequired = true
				}
			}
		}
		if !allowed {
			continue
		}
		if unit == "strongswan" {
			if swanctl := findBinary("/usr/sbin/swanctl", "/sbin/swanctl"); swanctl != "" {
				if err := exec.Command(swanctl, "--load-all").Run(); err != nil {
					failed = append(failed, "swanctl")
					continue
				}
			}
		}
		// Always restart Kea DHCPv4, Unbound, and Suricata so newly created VLAN netdevs/IPs are bound immediately
		action := "reload-or-restart"
		if unit == "kea-dhcp4-server" || unit == "unbound" || unit == "suricata" {
			action = "restart"
			_ = exec.Command(systemctlBin, "reset-failed", unit).Run()
		}
		if err := runCmdChecked(systemctlBin, action, unit); err != nil {
			failed = append(failed, unit)
			if isRequired {
				return reloaded, failed, fmt.Errorf("required daemon %s failed %s: %w", unit, action, err)
			}
			continue
		}
		reloaded = append(reloaded, "unit:"+unit)
	}

	return reloaded, failed, nil
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"status":    "healthy",
		"service":   "securegate-configd",
		"nftBin":    findBinary("/usr/sbin/nft", "/sbin/nft") != "",
		"ipBin":     findBinary("/sbin/ip", "/usr/sbin/ip") != "",
		"suricata":  findBinary("/usr/bin/suricata", "/usr/sbin/suricata") != "",
		"unbound":   findBinary("/usr/sbin/unbound-checkconf") != "",
		"squid":     findBinary("/usr/sbin/squid") != "",
		"keaDhcp4":  findBinary("/usr/sbin/kea-dhcp4") != "",
	})
}

func handleApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req ApplyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	applyMutex.Lock()
	defer applyMutex.Unlock()

	if err := validateNftSyntax(req.NftScript); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(ApplyResponse{
			Success: false, RevisionID: req.RevisionID, FailedTargets: []string{"nftables"}, Message: err.Error(),
		})
		return
	}

	prevSnapshot, err := snapshotActiveNft()
	if err != nil {
		http.Error(w, "snapshot failure: "+err.Error(), http.StatusInternalServerError)
		return
	}

	if err := applyAtomicNft(req.NftScript); err != nil {
		rolledBack := false
		if prevSnapshot != "" {
			if prevData, readErr := os.ReadFile(prevSnapshot); readErr == nil {
				if rbErr := applyAtomicNft(string(prevData)); rbErr == nil {
					rolledBack = true
				}
			}
		}
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ApplyResponse{
			Success: false, RevisionID: req.RevisionID, RolledBack: rolledBack, FailedTargets: []string{"nftables"}, Message: err.Error(),
		})
		return
	}

	sum := sha256.Sum256([]byte(req.NftScript))
	_ = json.NewEncoder(w).Encode(ApplyResponse{
		Success: true, RevisionID: req.RevisionID, Digest: hex.EncodeToString(sum[:]), AppliedServices: []string{"nftables"}, Message: "nftables configuration committed cleanly",
	})
}

func handleApplyBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req ApplyBundleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	applyMutex.Lock()
	defer applyMutex.Unlock()

	// 1. Pre-flight parameter validation before any disk or kernel change
	if err := validateBundleInputs(&req); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(ApplyResponse{
			Success: false, RevisionID: req.RevisionID, FailedTargets: []string{"validation"}, Message: err.Error(),
		})
		return
	}

	// 2. Capture complete rollback snapshot (nftables, configs, VLANs, routes)
	prevNftSnapshot, err := snapshotActiveNft()
	if err != nil {
		http.Error(w, "nftables snapshot failure: "+err.Error(), http.StatusInternalServerError)
		return
	}
	fileBackups, err := snapshotManagedFiles(req.Configs)
	if err != nil {
		http.Error(w, "config snapshot failure: "+err.Error(), http.StatusInternalServerError)
		return
	}
	prevVlans := loadPreviousManagedVlans()
	savedRoutes, _ := captureCurrentRoutes()
	qosDevs := []string{}
	for _, q := range req.Qos {
		qosDevs = append(qosDevs, q.InterfaceName)
	}

	rollbackAll := func() bool {
		ok := true
		if err := restoreManagedFiles(fileBackups); err != nil {
			ok = false
		}
		if prevNftSnapshot != "" {
			if prevData, readErr := os.ReadFile(prevNftSnapshot); readErr == nil {
				if rbErr := applyAtomicNft(string(prevData)); rbErr != nil {
					ok = false
				}
			}
		}
		rollbackNetworkPrimitives(prevVlans, req.Vlans, savedRoutes, qosDevs)
		return ok
	}

	// 3. Stage & write all allowlisted config files atomically + ensure runtime dirs
	applied := []string{}
	warnings := []string{}
	unitsToReload := map[string]bool{}
	writtenSpecs := []struct {
		key  string
		spec configTargetSpec
	}{}

	backupByPath := map[string]fileBackup{}
	for _, b := range fileBackups {
		backupByPath[b.Path] = b
	}
	unitChanged := map[string]bool{}
	systemctlBin := findBinary("/bin/systemctl", "/usr/bin/systemctl")
	isUnitActive := func(unit string) bool {
		if systemctlBin == "" || unit == "" {
			return false
		}
		return exec.Command(systemctlBin, "is-active", "--quiet", unit).Run() == nil
	}

	for key, content := range req.Configs {
		spec, _ := resolveTargetSpec(key)
		prev, hasPrev := backupByPath[spec.Path]
		changed := !hasPrev || !prev.Existed || !bytes.Equal(prev.Content, []byte(content))
		if err := writeFileAtomic(spec.Path, content, spec.Mode); err != nil {
			rb := rollbackAll()
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(ApplyResponse{
				Success: false, RevisionID: req.RevisionID, RolledBack: rb, FailedTargets: []string{key},
				Message: fmt.Sprintf("atomic write failed for %s: %v", spec.Path, err),
			})
			return
		}
		applied = append(applied, key)
		if changed && spec.Unit != "" {
			unitChanged[spec.Unit] = true
		}
		if spec.Unit != "" && (spec.Required || changed || !isUnitActive(spec.Unit)) {
			unitsToReload[spec.Unit] = true
		}
		if spec.Validator != "" && (spec.Required || changed || !isUnitActive(spec.Unit)) {
			writtenSpecs = append(writtenSpecs, struct {
				key  string
				spec configTargetSpec
			}{key: key, spec: spec})
		}
	}
	// If VLANs changed, ensure kea/unbound reload even if only interfaces shifted
	if len(req.Vlans) > 0 {
		unitsToReload["kea-dhcp4-server"] = true
		unitsToReload["unbound"] = true
	}
	_ = unitChanged
	warnings = append(warnings, ensureServiceRuntimeDeps(&req)...)

	// 4. Commit kernel network primitives FIRST so VLAN netdevs (e.g. enp7s0.30) exist before Kea/Unbound/nftables validate & bind
	netApplied, netErr := applyNetworkPrimitivesStrict(&req)
	applied = append(applied, netApplied...)
	if netErr != nil {
		rb := rollbackAll()
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ApplyResponse{
			Success: false, RevisionID: req.RevisionID, RolledBack: rb, FailedTargets: []string{"iproute2"},
			Message: netErr.Error(),
		})
		return
	}

	// 5. Service-specific binary validation (kea-dhcp4 -t, unbound-checkconf, suricata -T, squid -k parse, keepalived -t)
	validatedValidators := map[string]bool{}
	for _, ws := range writtenSpecs {
		if validatedValidators[ws.spec.Validator] {
			continue
		}
		validatedValidators[ws.spec.Validator] = true
		if err := validateServiceFileBinary(ws.spec.Validator, ws.spec.Path, &req); err != nil {
			if ws.spec.Required {
				rb := rollbackAll()
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(ApplyResponse{
					Success: false, RevisionID: req.RevisionID, RolledBack: rb, FailedTargets: []string{ws.key}, Warnings: warnings,
					Message: err.Error(),
				})
				return
			}
			// Auxiliary / optional unit validation failure must not roll back core VLAN/DHCP/nftables
			delete(unitsToReload, ws.spec.Unit)
			warnings = append(warnings, fmt.Sprintf("%s skipped (%v)", ws.spec.Unit, err))
		}
	}

	// 6. Validate & apply nftables atomically
	if err := validateNftSyntax(req.NftScript); err != nil {
		rb := rollbackAll()
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(ApplyResponse{
			Success: false, RevisionID: req.RevisionID, RolledBack: rb, FailedTargets: []string{"nftables"}, Warnings: warnings,
			Message: err.Error(),
		})
		return
	}
	if err := applyAtomicNft(req.NftScript); err != nil {
		rb := rollbackAll()
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ApplyResponse{
			Success: false, RevisionID: req.RevisionID, RolledBack: rb, FailedTargets: []string{"nftables"}, Warnings: warnings,
			Message: err.Error(),
		})
		return
	}
	applied = append(applied, "nftables")

	// 7. Transactional systemd daemon restarts/reloads (core Kea + Unbound are required; optional units warn cleanly)
	unitApplied, failedUnits, reloadErr := reloadAllowlistedUnitsStrict(unitsToReload, &req)
	applied = append(applied, unitApplied...)
	if reloadErr != nil {
		rb := rollbackAll()
		_, _, _ = reloadAllowlistedUnitsStrict(unitsToReload, &req)
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(ApplyResponse{
			Success: false, RevisionID: req.RevisionID, RolledBack: rb, FailedTargets: failedUnits, Warnings: warnings,
			Message: fmt.Sprintf("Transactional rollback executed after required daemon failure: %v", reloadErr),
		})
		return
	}
	for _, fu := range failedUnits {
		warnings = append(warnings, fmt.Sprintf("auxiliary daemon %s did not reload cleanly", fu))
	}

	sum := sha256.Sum256([]byte(req.NftScript))
	w.Header().Set("Content-Type", "application/json")
	msg := fmt.Sprintf("Committed and verified revision %s across %d OS targets", req.RevisionID, len(applied))
	if len(warnings) > 0 {
		msg = fmt.Sprintf("%s (%d warning(s): %s)", msg, len(warnings), strings.Join(warnings, "; "))
	}
	_ = json.NewEncoder(w).Encode(ApplyResponse{
		Success:         true,
		RevisionID:      req.RevisionID,
		Digest:          hex.EncodeToString(sum[:]),
		RolledBack:      false,
		AppliedServices: applied,
		FailedTargets:   failedUnits,
		Warnings:        warnings,
		Message:         msg,
	})
}

func main() {
	sockPath := flag.String("socket", "/run/securegate/configd.sock", "Unix socket path")
	sockGroup := flag.String("group", "securegate-ctrl", "Unix group authorized to access configd socket")
	flag.Parse()

	_ = os.MkdirAll(filepath.Dir(*sockPath), 0750)
	_ = os.Remove(*sockPath)

	listener, err := net.Listen("unix", *sockPath)
	if err != nil {
		log.Fatalf("failed to listen on %s: %v", *sockPath, err)
	}

	if grp, lookupErr := user.LookupGroup(*sockGroup); lookupErr == nil {
		if gid, parseErr := strconv.Atoi(grp.Gid); parseErr == nil {
			_ = os.Chown(filepath.Dir(*sockPath), 0, gid)
			if err := os.Chown(*sockPath, 0, gid); err != nil {
				log.Fatalf("failed to chown socket to group %s: %v", *sockGroup, err)
			}
		}
	} else {
		log.Printf("warning: group %s not found; socket owned by default UID/GID", *sockGroup)
	}

	if err := os.Chmod(*sockPath, 0660); err != nil {
		log.Fatalf("failed to chmod socket: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", handleHealth)
	mux.HandleFunc("/v1/nftables/apply", handleApply)
	mux.HandleFunc("/v1/apply-bundle", handleApplyBundle)

	log.Printf("securegate-configd listening on unix://%s (group=%s mode=0660)", *sockPath, *sockGroup)
	log.Fatal(http.Serve(listener, mux))
}
