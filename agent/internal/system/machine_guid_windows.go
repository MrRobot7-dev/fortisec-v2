//go:build windows

package system

import (
	"golang.org/x/sys/windows/registry"
)

// readMachineGuid returns the Windows MachineGuid from the registry.
//
// Source: HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid (REG_SZ).
// This GUID is generated at Windows install time and persists across
// reboots, software wipes, and (importantly for our use case) every
// Deep-Freeze / Faronics restore. Only a full reinstall of Windows
// or an explicit registry edit changes it.
//
// Used as the high-entropy component of the per-host fingerprint hash
// the agent sends during registration so the backend can rebind to the
// same agent row after a reimage instead of creating a new entry.
//
// Returns "" if the key is unreadable — non-fatal; the fingerprint
// degrades to a hostname-only hash, the agent still registers, the
// dashboard just won't deduplicate properly for that endpoint.
func readMachineGuid() string {
	k, err := registry.OpenKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Cryptography`,
		registry.QUERY_VALUE|registry.WOW64_64KEY,
	)
	if err != nil {
		return ""
	}
	defer k.Close()

	guid, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return ""
	}
	return guid
}
