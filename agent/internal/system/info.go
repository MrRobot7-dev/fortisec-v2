// Package system provides host information gathering.
package system

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
)

// HostInfo contains information about the machine running the agent.
type HostInfo struct {
	Hostname       string
	IPAddress      string
	OSVersion      string
	MachineIDHash  string // SHA-256(lowercase hostname + "|" + machine guid)
}

// GetHostInfo gathers host info for agent registration.
func GetHostInfo() (*HostInfo, error) {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}

	ip := getOutboundIP()
	osVersion := fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH)
	machineIDHash := MachineID(hostname)

	return &HostInfo{
		Hostname:      hostname,
		IPAddress:     ip,
		OSVersion:     osVersion,
		MachineIDHash: machineIDHash,
	}, nil
}

// MachineID returns a stable per-host fingerprint hash. It is the SHA-256
// of the lowercase hostname joined to the platform-specific machine GUID
// (Windows: HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid; non-Windows:
// empty string, hash collapses to hostname-only fingerprint).
//
// Used by the FortiSec backend to deduplicate agents that re-register
// after a Deep-Freeze / Faronics reimage — the GUID survives every
// process-level wipe and only changes on a full disk format.
func MachineID(hostname string) string {
	guid := readMachineGuid()
	h := sha256.New()
	h.Write([]byte(strings.ToLower(strings.TrimSpace(hostname))))
	h.Write([]byte("|"))
	h.Write([]byte(strings.TrimSpace(guid)))
	return hex.EncodeToString(h.Sum(nil))
}

// getOutboundIP returns the preferred outbound IP of this machine.
func getOutboundIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP.String()
}
