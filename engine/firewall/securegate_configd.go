// ITN SecureGate OS — securegate-configd (Linux Control Plane Daemon in Go)
// Manages transactional nftables validation (nft -c -f), atomic apply, and automatic rollback.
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
	"sync"
	"time"
)

const (
	activeNftPath = "/etc/nftables.conf"
	backupDir     = "/var/lib/securegate/snapshots"
)

type ApplyRequest struct {
	RevisionID string `json:"revision_id"`
	Actor      string `json:"actor"`
	NftScript  string `json:"nft_script"`
}

type ApplyResponse struct {
	Success    bool   `json:"success"`
	RevisionID string `json:"revision_id"`
	Digest     string `json:"digest"`
	RolledBack bool   `json:"rolled_back"`
	Message    string `json:"message"`
}

var applyMutex sync.Mutex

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

	// Strict dry-run check with nft -c -f (no shell invocation)
	cmd := exec.Command("/usr/sbin/nft", "-c", "-f", tmpFile.Name())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nftables validation failed: %s", stderr.String())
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

func applyAtomic(script string) error {
	tmpTarget := activeNftPath + ".staging"
	if err := os.WriteFile(tmpTarget, []byte(script), 0640); err != nil {
		return err
	}
	if err := os.Rename(tmpTarget, activeNftPath); err != nil {
		return err
	}
	cmd := exec.Command("/usr/sbin/nft", "-f", activeNftPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("atomic nft apply failed: %s", stderr.String())
	}
	return nil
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

	if err := applyAtomic(req.NftScript); err != nil {
		rolledBack := false
		if prevSnapshot != "" {
			if prevData, readErr := os.ReadFile(prevSnapshot); readErr == nil {
				if rbErr := applyAtomic(string(prevData)); rbErr == nil {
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
		Success: true, RevisionID: req.RevisionID, Digest: hex.EncodeToString(sum[:]), Message: "Configuration committed cleanly",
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
	mux.HandleFunc("/v1/nftables/apply", handleApply)

	log.Printf("securegate-configd listening on unix://%s", *sockPath)
	log.Fatal(http.Serve(listener, mux))
}
