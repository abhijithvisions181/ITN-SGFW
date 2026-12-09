// ITN SecureGate OS — securegate-configd (Linux Control Plane Daemon in Go)
// Manages transactional validation, atomic /etc config writes, iproute2 VLAN/route/tc application,
// automatic nftables rollback, and allowlisted systemd daemon reloads with zero shell invocation.
// Developed by INTERTECHNEEDS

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
)

var (
	reIfaceName = regexp.MustCompile(`^[a-zA-Z0-9._-]{2,15}$`)
	reIpv4Cidr  = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$`)
)

// Strict allowlist mapping logical bundle keys to fixed canonical OS paths & systemd units.
type configTargetSpec struct {
	Path        string
	Unit        string
	Validator   string
	Mode        os.FileMode
}

var allowlistedTargets = map[string]configTargetSpec{
	"frr":            {Path: "/etc/frr/frr.conf", Unit: "frr", Validator: "", Mode: 0640},
	"kea_dhcp4":      {Path: "/etc/kea/kea-dhcp4.conf", Unit: "kea-dhcp4-server", Validator: "json", Mode: 0640},
	"unbound":        {Path: "/etc/unbound/unbound.conf", Unit: "unbound", Validator: "unbound-checkconf", Mode: 0640},
	"suricata_yaml":  {Path: "/etc/suricata/suricata.yaml", Unit: "suricata", Validator: "", Mode: 0640},
	"suricata_rules": {Path: "/var/lib/suricata/rules/securegate-custom.rules", Unit: "suricata", Validator: "", Mode: 0640},
	"clamav":         {Path: "/etc/clamav/clamd.conf", Unit: "clamav-daemon", Validator: "", Mode: 0640},
	"squid_tls_app":  {Path: "/etc/squid/conf.d/securegate-tls-app.conf", Unit: "squid", Validator: "squid", Mode: 0640},
	"swanctl":        {Path: "/etc/swanctl/swanctl.conf", Unit: "strongswan", Validator: "", Mode: 0600},
	"openvpn":        {Path: "/etc/openvpn/server/server.conf", Unit: "openvpn-server@server", Validator: "", Mode: 0600},
	"wireguard":      {Path: "/etc/wireguard/wg0.conf", Unit: "wg-quick@wg0", Validator: "", Mode: 0600},
	"keepalived":     {Path: "/etc/keepalived/keepalived.conf", Unit: "keepalived", Validator: "", Mode: 0640},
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
}

type ApplyBundleRequest struct {
	RevisionID string            `json:"revision_id"`
	Actor      string            `json:"actor"`
	NftScript  string            `json:"nft_script"`
	Configs    map[string]string `json:"configs"`
	Vlans      []VlanSpec        `json:"vlans"`
	Routes     []RouteSpec       `json:"routes"`
	Qos        []QosSpec         `json:"qos"`
}

type ApplyResponse struct {
	Success         bool     `json:"success"`
	RevisionID      string   `json:"revision_id"`
	Digest          string   `json:"digest"`
	RolledBack      bool     `json:"rolled_back"`
	AppliedServices []string `json:"applied_services,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
	Message         string   `json:"message"`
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

func validateNftSyntax(script string) error {
	tmpFile, err := os.CreateTemp("", "securegate-nft-*.conf")
	if err != nil {
		return err
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.WriteString(script); err != nil {
		return err
	}
	tmpFile.Close()

	nftBin := findBinary("/usr/sbin/nft", "/sbin/nft")
	if nftBin == "" {
		return errors.New("nft binary not found on host")
	}

	// Strict dry-run check with nft -c -f (no shell invocation)
	cmd := exec.Command(nftBin, "-c", "-f", tmpFile.Name())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nftables validation failed: %s", strings.TrimSpace(stderr.String()))
	}
	return nil
}

func validateConfigContent(spec configTargetSpec, content string) error {
	if spec.Validator == "json" {
		var js interface{}
		if err := json.Unmarshal([]byte(content), &js); err != nil {
			return fmt.Errorf("JSON validation failed for %s: %w", spec.Path, err)
		}
	}
	return nil
}

func snapshotActive() (string, error) {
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

func writeFileAtomic(targetPath, content string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(targetPath), 0750); err != nil {
		return err
	}
	tmpPath := targetPath + ".staging"
	if err := os.WriteFile(tmpPath, []byte(content), mode); err != nil {
		return err
	}
	return os.Rename(tmpPath, targetPath)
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

func applyNetworkPrimitives(req *ApplyBundleRequest) ([]string, []string) {
	ipBin := findBinary("/sbin/ip", "/usr/sbin/ip")
	tcBin := findBinary("/sbin/tc", "/usr/sbin/tc")
	applied := []string{}
	warnings := []string{}

	if ipBin == "" {
		warnings = append(warnings, "iproute2 binary unavailable; skipped kernel VLAN/route updates")
		return applied, warnings
	}

	// Apply 802.1Q VLAN interfaces deterministically via direct exec.Command
	for _, v := range req.Vlans {
		if v.VlanID < 2 || v.VlanID > 4094 || !reIfaceName.MatchString(v.ParentInterface) || !reIfaceName.MatchString(v.LinuxName) || !reIpv4Cidr.MatchString(v.Ipv4Cidr) {
			warnings = append(warnings, fmt.Sprintf("skipped invalid VLAN spec %s", v.LinuxName))
			continue
		}
		_ = exec.Command(ipBin, "link", "add", "link", v.ParentInterface, "name", v.LinuxName, "type", "vlan", "id", strconv.Itoa(v.VlanID)).Run()
		_ = exec.Command(ipBin, "addr", "replace", v.Ipv4Cidr, "dev", v.LinuxName).Run()
		linkState := "up"
		if !v.AdminUp {
			linkState = "down"
		}
		if err := exec.Command(ipBin, "link", "set", "dev", v.LinuxName, linkState).Run(); err == nil {
			applied = append(applied, "vlan:"+v.LinuxName)
		}
	}

	// Apply Static Routes
	for _, rt := range req.Routes {
		if !reIpv4Cidr.MatchString(rt.DestinationCidr) || !reIpv4Cidr.MatchString(rt.Gateway) || !reIfaceName.MatchString(rt.InterfaceName) {
			warnings = append(warnings, fmt.Sprintf("skipped invalid route %s", rt.DestinationCidr))
			continue
		}
		metric := rt.Metric
		if metric < 1 || metric > 65535 {
			metric = 10
		}
		if err := exec.Command(ipBin, "route", "replace", rt.DestinationCidr, "via", rt.Gateway, "dev", rt.InterfaceName, "metric", strconv.Itoa(metric)).Run(); err == nil {
			applied = append(applied, "route:"+rt.DestinationCidr)
		}
	}

	// Apply tc HTB QoS shaping rules cleanly per egress interface
	if tcBin != "" && len(req.Qos) > 0 {
		qdiscCleared := map[string]bool{}
		for idx, q := range req.Qos {
			if !reIfaceName.MatchString(q.InterfaceName) {
				continue
			}
			if !qdiscCleared[q.InterfaceName] {
				_ = exec.Command(tcBin, "qdisc", "del", "dev", q.InterfaceName, "root").Run()
				_ = exec.Command(tcBin, "qdisc", "add", "dev", q.InterfaceName, "root", "handle", "1:", "htb", "default", "30").Run()
				qdiscCleared[q.InterfaceName] = true
			}
			classId := fmt.Sprintf("1:%d", 10+idx)
			rate := fmt.Sprintf("%.0fmbit", q.GuaranteedMbps)
			ceil := fmt.Sprintf("%.0fmbit", q.CeilingMbps)
			prio := strconv.Itoa(q.PriorityClass)
			if err := exec.Command(tcBin, "class", "replace", "dev", q.InterfaceName, "parent", "1:", "classid", classId, "htb", "rate", rate, "ceil", ceil, "prio", prio).Run(); err == nil {
				applied = append(applied, "qos:"+q.InterfaceName+":"+classId)
			}
		}
	}

	return applied, warnings
}

func reloadAllowlistedUnits(units map[string]bool) ([]string, []string) {
	systemctlBin := findBinary("/bin/systemctl", "/usr/bin/systemctl")
	reloaded := []string{}
	warnings := []string{}
	if systemctlBin == "" {
		return reloaded, warnings
	}
	for unit := range units {
		// Only restart units registered in allowlistedTargets
		allowed := false
		for _, spec := range allowlistedTargets {
			if spec.Unit == unit {
				allowed = true
				break
			}
		}
		if !allowed || unit == "" {
			continue
		}
		if unit == "strongswan" {
			if swanctl := findBinary("/usr/sbin/swanctl", "/sbin/swanctl"); swanctl != "" {
				_ = exec.Command(swanctl, "--load-all").Run()
			}
		}
		if err := exec.Command(systemctlBin, "reload-or-restart", unit).Run(); err != nil {
			warnings = append(warnings, fmt.Sprintf("service %s reload skipped/warn: %v", unit, err))
		} else {
			reloaded = append(reloaded, "unit:"+unit)
		}
	}
	return reloaded, warnings
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"status":  "healthy",
		"service": "securegate-configd",
		"nftBin":  findBinary("/usr/sbin/nft", "/sbin/nft") != "",
		"ipBin":   findBinary("/sbin/ip", "/usr/sbin/ip") != "",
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
			Success: false, RevisionID: req.RevisionID, Message: err.Error(),
		})
		return
	}

	prevSnapshot, err := snapshotActive()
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
			Success: false, RevisionID: req.RevisionID, RolledBack: rolledBack, Message: err.Error(),
		})
		return
	}

	sum := sha256.Sum256([]byte(req.NftScript))
	_ = json.NewEncoder(w).Encode(ApplyResponse{
		Success: true, RevisionID: req.RevisionID, Digest: hex.EncodeToString(sum[:]), Message: "nftables configuration committed cleanly",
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

	// 1. Pre-flight syntax checks before mutating host configs
	if err := validateNftSyntax(req.NftScript); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(ApplyResponse{
			Success: false, RevisionID: req.RevisionID, Message: err.Error(),
		})
		return
	}

	for key, content := range req.Configs {
		spec, ok := allowlistedTargets[key]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(ApplyResponse{
				Success: false, RevisionID: req.RevisionID, Message: "Disallowed configuration key: " + key,
			})
			return
		}
		if err := validateConfigContent(spec, content); err != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(ApplyResponse{
				Success: false, RevisionID: req.RevisionID, Message: err.Error(),
			})
			return
		}
	}

	prevSnapshot, err := snapshotActive()
	if err != nil {
		http.Error(w, "snapshot failure: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// 2. Apply nftables atomically with automatic snapshot rollback on kernel failure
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
			Success: false, RevisionID: req.RevisionID, RolledBack: rolledBack, Message: err.Error(),
		})
		return
	}

	applied := []string{"nftables"}
	warnings := []string{}
	unitsToReload := map[string]bool{}

	// 3. Apply iproute2 VLANs, routes, and tc QoS policies
	netApplied, netWarns := applyNetworkPrimitives(&req)
	applied = append(applied, netApplied...)
	warnings = append(warnings, netWarns...)

	// 4. Write allowlisted service configs atomically and collect systemd units to reload
	for key, content := range req.Configs {
		spec := allowlistedTargets[key]
		if err := writeFileAtomic(spec.Path, content, spec.Mode); err != nil {
			warnings = append(warnings, fmt.Sprintf("write %s failed: %v", spec.Path, err))
			continue
		}
		applied = append(applied, key)
		unitsToReload[spec.Unit] = true
	}

	// 5. Reload allowlisted Linux daemons
	unitApplied, unitWarns := reloadAllowlistedUnits(unitsToReload)
	applied = append(applied, unitApplied...)
	warnings = append(warnings, unitWarns...)

	sum := sha256.Sum256([]byte(req.NftScript))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ApplyResponse{
		Success:         true,
		RevisionID:      req.RevisionID,
		Digest:          hex.EncodeToString(sum[:]),
		AppliedServices: applied,
		Warnings:        warnings,
		Message:         fmt.Sprintf("Committed revision %s across %d OS targets", req.RevisionID, len(applied)),
	})
}

func main() {
	sockPath := flag.String("socket", "/run/securegate/configd.sock", "Unix socket path")
	flag.Parse()

	_ = os.MkdirAll(filepath.Dir(*sockPath), 0750)
	_ = os.Remove(*sockPath)

	listener, err := net.Listen("unix", *sockPath)
	if err != nil {
		log.Fatalf("failed to listen on %s: %v", *sockPath, err)
	}
	if err := os.Chmod(*sockPath, 0660); err != nil {
		log.Fatalf("failed to chmod socket: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", handleHealth)
	mux.HandleFunc("/v1/nftables/apply", handleApply)
	mux.HandleFunc("/v1/apply-bundle", handleApplyBundle)

	log.Printf("securegate-configd listening on unix://%s", *sockPath)
	log.Fatal(http.Serve(listener, mux))
}
