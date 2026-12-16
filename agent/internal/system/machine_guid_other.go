//go:build !windows

package system

// readMachineGuid is a no-op on non-Windows builds. The fingerprint
// hash degrades to a hostname-only digest, which is good enough for
// CI / test builds that compile the agent on Linux for unit testing
// the cross-platform parts. The production agent only runs on Windows.
func readMachineGuid() string {
	return ""
}
