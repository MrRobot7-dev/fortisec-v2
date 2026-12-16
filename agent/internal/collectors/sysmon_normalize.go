//go:build windows

package collectors

import (
	"strings"
)

// mapSysmonEventFields normalises Sysmon event-data field names to the
// names that backend detection rules already expect (process_name,
// command_line, source_ip, destination_ip, query_name, ...).
//
// Sysmon ships with a different XML schema than the native Security /
// System channels, so we cannot rely on the generic snake-case mapping
// alone. Sysmon also packs multiple hashes into one comma-separated
// "Hashes" field — we split that out so the IOC matcher's per-field
// sha256/md5 lookup works without further plumbing.
//
// Reference: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
func mapSysmonEventFields(eventID int, details map[string]interface{}) {
	switch eventID {

	case 1: // Process Create — richer than 4688
		copyKey(details, "image", "process_name")
		copyKey(details, "command_line", "command_line")
		copyKey(details, "parent_image", "parent_process_name")
		copyKey(details, "parent_command_line", "parent_command_line")
		copyKey(details, "parent_process_id", "parent_process_id")
		copyKey(details, "user", "user")
		copyKey(details, "integrity_level", "integrity_level")
		copyKey(details, "current_directory", "current_directory")
		copyKey(details, "logon_id", "logon_id")
		copyKey(details, "process_id", "process_id")
		splitSysmonHashes(details)

	case 3: // Network Connection — the big unlock
		copyKey(details, "image", "process_name")
		copyKey(details, "user", "user")
		copyKey(details, "source_ip", "source_ip")
		copyKey(details, "source_port", "source_port")
		copyKey(details, "source_hostname", "source_hostname")
		copyKey(details, "destination_ip", "destination_ip")
		copyKey(details, "destination_port", "destination_port")
		copyKey(details, "destination_hostname", "destination_domain")
		copyKey(details, "protocol", "protocol")
		copyKey(details, "initiated", "initiated")
		copyKey(details, "process_id", "process_id")

	case 7: // Image (DLL) Loaded
		copyKey(details, "image", "process_name")
		copyKey(details, "image_loaded", "image_loaded")
		copyKey(details, "signed", "image_signed")
		copyKey(details, "signature", "image_signature")
		copyKey(details, "signature_status", "image_signature_status")
		copyKey(details, "user", "user")
		copyKey(details, "process_id", "process_id")
		splitSysmonHashes(details)

	case 8: // CreateRemoteThread — classic process-injection signal
		copyKey(details, "source_image", "source_process_name")
		copyKey(details, "source_process_id", "source_process_id")
		copyKey(details, "target_image", "target_process_name")
		copyKey(details, "target_process_id", "target_process_id")
		copyKey(details, "new_thread_id", "new_thread_id")
		copyKey(details, "start_address", "start_address")
		copyKey(details, "start_module", "start_module")
		copyKey(details, "start_function", "start_function")
		copyKey(details, "source_user", "source_user")
		copyKey(details, "target_user", "target_user")
		// Convenience: surface a single `user` for rules that expect it
		copyKey(details, "source_user", "user")

	case 10: // ProcessAccess — LSASS-read primitive when target=lsass.exe
		copyKey(details, "source_image", "source_process_name")
		copyKey(details, "source_process_id", "source_process_id")
		copyKey(details, "source_process_guid", "source_process_guid")
		copyKey(details, "target_image", "target_process_name")
		copyKey(details, "target_process_id", "target_process_id")
		copyKey(details, "granted_access", "granted_access")
		copyKey(details, "call_trace", "call_trace")
		copyKey(details, "source_user", "user")

	case 11: // FileCreate
		copyKey(details, "image", "process_name")
		copyKey(details, "target_filename", "file_path")
		copyKey(details, "user", "user")
		copyKey(details, "creation_utc_time", "file_creation_time")
		copyKey(details, "process_id", "process_id")

	case 13: // Registry Value Set
		copyKey(details, "image", "process_name")
		copyKey(details, "target_object", "registry_key")
		copyKey(details, "details", "registry_value")
		copyKey(details, "user", "user")
		copyKey(details, "process_id", "process_id")
		copyKey(details, "event_type", "registry_event_type")

	case 22: // DNS Query — the second-half of network telemetry
		copyKey(details, "image", "process_name")
		copyKey(details, "query_name", "query_name")
		copyKey(details, "query_status", "query_status")
		copyKey(details, "query_results", "query_results")
		copyKey(details, "user", "user")
		copyKey(details, "process_id", "process_id")
		// Expose `domain` for rules / IOC matcher that look at domain fields.
		copyKey(details, "query_name", "domain")
		// First resolved IP, if present, exposed for DNS↔Network correlation
		// (Sysmon writes results like: "type:  5 example.com;type: 1 1.2.3.4;").
		if results, ok := details["query_results"].(string); ok {
			if ip := extractFirstIPv4(results); ip != "" {
				details["resolved_ip"] = ip
			}
		}

	case 23: // FileDelete (binary tampering signal)
		copyKey(details, "image", "process_name")
		copyKey(details, "target_filename", "file_path")
		copyKey(details, "user", "user")
		copyKey(details, "is_executable", "file_is_executable")
		copyKey(details, "process_id", "process_id")
		splitSysmonHashes(details)
	}
}

// copyKey copies details[src] to details[dst] if src is present and dst is not
// already set. Idempotent — safe to call repeatedly.
func copyKey(details map[string]interface{}, src, dst string) {
	if _, alreadySet := details[dst]; alreadySet {
		return
	}
	if v, ok := details[src]; ok && v != nil {
		if s, isString := v.(string); isString && s == "" {
			return
		}
		details[dst] = v
	}
}

// splitSysmonHashes parses Sysmon's "Hashes" field, which carries multiple
// hash types in one comma-separated string:
//
//	SHA1=A6E3D0..., MD5=A9F1..., SHA256=8DA1..., IMPHASH=66E...
//
// Splitting them out into individual top-level fields lets the existing IOC
// matcher's per-field sha256/md5 lookup fire without modification.
func splitSysmonHashes(details map[string]interface{}) {
	raw, ok := details["hashes"].(string)
	if !ok || raw == "" {
		return
	}
	for _, part := range strings.Split(raw, ",") {
		eq := strings.IndexByte(part, '=')
		if eq <= 0 || eq == len(part)-1 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(part[:eq]))
		val := strings.TrimSpace(part[eq+1:])
		if val == "" {
			continue
		}
		switch key {
		case "sha256", "sha1", "md5", "imphash":
			details[key] = strings.ToLower(val)
		}
	}
}

// extractFirstIPv4 pulls the first dotted-quad it can find out of an arbitrary
// string. Used to surface a resolved IP from Sysmon Event 22's QueryResults
// field, which is a semicolon-delimited string mixing IPv4 and IPv6 records.
func extractFirstIPv4(s string) string {
	const digits = "0123456789"
	for i := 0; i < len(s); i++ {
		if !strings.ContainsRune(digits, rune(s[i])) {
			continue
		}
		// Walk a candidate "a.b.c.d" starting at i.
		end := i
		dots := 0
		for end < len(s) {
			c := s[end]
			if c == '.' {
				dots++
				end++
				continue
			}
			if !strings.ContainsRune(digits, rune(c)) {
				break
			}
			end++
		}
		if dots == 3 && end-i >= 7 && end-i <= 15 {
			cand := s[i:end]
			// Basic shape check: 4 octets, each 1–3 chars, each ≤ 255.
			parts := strings.Split(cand, ".")
			if len(parts) == 4 {
				ok := true
				for _, p := range parts {
					if len(p) == 0 || len(p) > 3 {
						ok = false
						break
					}
					n := 0
					for _, d := range p {
						n = n*10 + int(d-'0')
					}
					if n > 255 {
						ok = false
						break
					}
				}
				if ok {
					return cand
				}
			}
		}
		i = end
	}
	return ""
}
