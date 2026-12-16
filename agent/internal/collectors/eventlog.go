//go:build windows

// Package collectors provides telemetry collection from Windows sources.
//
// eventlog.go subscribes to Windows Event Log channels and pushes
// security-relevant events into the ring buffer.
//
// Config-driven: channels and event IDs come from agent.yaml,
// not hardcoded. This makes it easy to add new channels without
// recompiling.
package collectors

import (
	"encoding/xml"
	"log"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"fortisec-agent/internal/buffer"
	"fortisec-agent/internal/config"
)

var (
	wevtapi            = syscall.NewLazyDLL("wevtapi.dll")
	procEvtSubscribe   = wevtapi.NewProc("EvtSubscribe")
	procEvtNext        = wevtapi.NewProc("EvtNext")
	procEvtRender      = wevtapi.NewProc("EvtRender")
	procEvtClose       = wevtapi.NewProc("EvtClose")
)

const (
	evtSubscribeToFutureEvents = 1
	evtRenderEventXml          = 1
)

// EventXML is the parsed structure of a rendered Windows event.
type EventXML struct {
	XMLName xml.Name `xml:"Event"`
	System  struct {
		EventID int    `xml:"EventID"`
		Channel string `xml:"Channel"`
		Computer string `xml:"Computer"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

// allowedEventIDs is built from config for O(1) lookup.
var allowedEventIDs map[int]bool

// procTree is the shared process ancestry cache, set by StartEventLog.
var procTree *ProcessTree

// StartEventLog subscribes to configured Windows Event Log channels
// and pushes matching events into the ring buffer.
func StartEventLog(cfg *config.Config, buf *buffer.Ring, pt *ProcessTree) {
	if !cfg.Collectors.EventLog.Enabled {
		log.Println("[eventlog] disabled in config")
		return
	}

	procTree = pt

	// Build allowed event ID set
	allowedEventIDs = make(map[int]bool, len(cfg.Collectors.EventLog.EventIDs))
	for _, id := range cfg.Collectors.EventLog.EventIDs {
		allowedEventIDs[id] = true
	}

	for _, channel := range cfg.Collectors.EventLog.Channels {
		go subscribeChannel(channel, buf)
	}
}

func subscribeChannel(channel string, buf *buffer.Ring) {
	channelPtr, _ := syscall.UTF16PtrFromString(channel)
	queryPtr, _ := syscall.UTF16PtrFromString("*")

	signalEvent, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		log.Printf("[eventlog] CreateEvent failed: %v", err)
		return
	}

	handle, _, callErr := procEvtSubscribe.Call(
		0,                                        // Session (local)
		uintptr(signalEvent),                     // Signal event
		uintptr(unsafe.Pointer(channelPtr)),
		uintptr(unsafe.Pointer(queryPtr)),
		0,                                        // Bookmark
		0,                                        // Context
		0,                                        // Callback
		evtSubscribeToFutureEvents,
	)
	if handle == 0 {
		log.Printf("[eventlog] failed to subscribe to %s: %v", channel, callErr)
		return
	}

	log.Printf("[eventlog] subscribed to channel: %s", channel)

	for {
		windows.WaitForSingleObject(signalEvent, 2000)
		readEvents(handle, buf)
	}
}

func readEvents(subHandle uintptr, buf *buffer.Ring) {
	var evtHandles [16]uintptr
	var returned uint32

	for {
		ret, _, _ := procEvtNext.Call(
			subHandle,
			uintptr(len(evtHandles)),
			uintptr(unsafe.Pointer(&evtHandles[0])),
			2000, // timeout ms
			0,    // flags
			uintptr(unsafe.Pointer(&returned)),
		)
		if ret == 0 || returned == 0 {
			break
		}

		for i := uint32(0); i < returned; i++ {
			renderAndProcess(evtHandles[i], buf)
			procEvtClose.Call(evtHandles[i])
		}
	}
}

func renderAndProcess(evtHandle uintptr, buf *buffer.Ring) {
	xmlBuf := make([]uint16, 32*1024) // 64KB buffer
	var bufUsed, propCount uint32

	ret, _, _ := procEvtRender.Call(
		0, // Context (nil = default)
		evtHandle,
		evtRenderEventXml,
		uintptr(len(xmlBuf)*2),
		uintptr(unsafe.Pointer(&xmlBuf[0])),
		uintptr(unsafe.Pointer(&bufUsed)),
		uintptr(unsafe.Pointer(&propCount)),
	)
	if ret == 0 {
		return
	}

	xmlStr := syscall.UTF16ToString(xmlBuf[:bufUsed/2])
	processEventXML(xmlStr, buf)
}

func processEventXML(xmlStr string, buf *buffer.Ring) {
	var evt EventXML
	if err := xml.Unmarshal([]byte(xmlStr), &evt); err != nil {
		return
	}

	// Filter by configured event IDs
	if len(allowedEventIDs) > 0 && !allowedEventIDs[evt.System.EventID] {
		return
	}

	// Drop noisy events that are never useful
	if shouldDrop(evt) {
		return
	}

	// Build details map from event data
	details := map[string]interface{}{
		"event_id": evt.System.EventID,
		"channel":  evt.System.Channel,
		"computer": evt.System.Computer,
	}
	for _, d := range evt.EventData.Data {
		details[toSnakeCase(d.Name)] = d.Value
	}

	// Map common field names to what the backend detection rules expect
	mapEventFields(evt.System.EventID, details)

	ts, err := time.Parse(time.RFC3339Nano, evt.System.TimeCreated.SystemTime)
	if err != nil {
		ts = time.Now().UTC()
	}

	// Record in process tree and enrich with ancestry (4688 only)
	if evt.System.EventID == 4688 && procTree != nil {
		pid, _ := details["process_id"].(string)
		ppid, _ := details["parent_process_id"].(string)
		pname, _ := details["process_name"].(string)
		cmdline, _ := details["command_line"].(string)
		user, _ := details["user"].(string)

		procTree.Record(ProcessInfo{
			PID:       pid,
			ParentPID: ppid,
			Name:      pname,
			CmdLine:   cmdline,
			User:      user,
			CreatedAt: ts,
		})

		// Attach ancestry chain so backend can display/analyze the full tree
		if ancestry := procTree.Ancestry(pid); len(ancestry) > 0 {
			chain := make([]interface{}, len(ancestry))
			for i, a := range ancestry {
				chain[i] = map[string]interface{}{
					"pid":  a.PID,
					"name": a.Name,
				}
			}
			details["ancestry"] = chain
		}
	}

	buf.Push(buffer.Event{
		EventType: "EventLog",
		Timestamp: ts,
		Details:   details,
	})
}

// shouldDrop filters out events that produce noise with zero detection value.
func shouldDrop(evt EventXML) bool {
	// 4624 (successful logon) is extremely noisy on every endpoint — but
	// LogonType=10 specifically is RDP, which is rare and high-value for
	// lateral-movement detection. Drop everything except LogonType=10.
	if evt.System.EventID == 4624 {
		for _, d := range evt.EventData.Data {
			if d.Name == "LogonType" && d.Value == "10" {
				return false // keep RDP logons
			}
		}
		return true // drop all other 4624s
	}

	for _, d := range evt.EventData.Data {
		if d.Name == "NewProcessName" || d.Name == "ProcessName" {
			lower := strings.ToLower(d.Value)
			if strings.HasSuffix(lower, "\\conhost.exe") {
				return true
			}
		}
	}
	return false
}

// mapEventFields normalizes Windows event data field names to the names
// expected by backend detection rules.
//
// Sysmon events (channel "Microsoft-Windows-Sysmon/Operational") use a
// different XML schema from Security/System and are delegated to
// mapSysmonEventFields. Detection rules then receive a single normalised
// namespace (process_name, command_line, source_ip, ...) regardless of
// whether the event came from Sysmon or a native audit channel.
func mapEventFields(eventID int, details map[string]interface{}) {
	if channel, ok := details["channel"].(string); ok &&
		strings.HasPrefix(channel, "Microsoft-Windows-Sysmon") {
		mapSysmonEventFields(eventID, details)
		return
	}

	switch eventID {
	case 4688: // Process creation
		// In Windows 4688:
		//   ProcessId    → creator (parent) PID   → mapped to parent_process_id
		//   NewProcessId → new (child) PID        → mapped to process_id
		// Capture parent FIRST, before overwriting process_id.
		if v, ok := details["process_id"]; ok {
			details["parent_process_id"] = v
		}
		if v, ok := details["new_process_id"]; ok {
			details["process_id"] = v
		}
		if v, ok := details["new_process_name"]; ok {
			details["process_name"] = v
		}
		if v, ok := details["process_command_line"]; ok {
			details["command_line"] = v
		}
		if v, ok := details["creator_process_name"]; ok {
			details["parent_process_name"] = v
		}
		if v, ok := details["target_user_name"]; ok {
			details["user"] = v
		}
	case 4625: // Failed logon
		if v, ok := details["target_user_name"]; ok {
			details["user"] = v
		}
		if v, ok := details["ip_address"]; ok {
			details["source_ip"] = v
		}
	case 4672: // Special privileges
		if v, ok := details["subject_user_name"]; ok {
			details["user"] = v
		}
		if v, ok := details["privilege_list"]; ok {
			details["privileges"] = v
		}
	case 7045: // Service install
		if v, ok := details["service_name"]; ok {
			details["service_name"] = v
		}
		if v, ok := details["image_path"]; ok {
			details["service_file_name"] = v
		}
	case 4720: // User account created
		if v, ok := details["target_user_name"]; ok {
			details["created_user"] = v
		}
		if v, ok := details["subject_user_name"]; ok {
			details["user"] = v // who performed the creation
		}
	case 4732: // Member added to security-enabled local group
		if v, ok := details["target_user_name"]; ok {
			details["target_group"] = v
		}
		if v, ok := details["subject_user_name"]; ok {
			details["user"] = v
		}
		if v, ok := details["member_name"]; ok {
			details["added_member"] = v
		}
	case 1102: // Audit log cleared
		if v, ok := details["subject_user_name"]; ok {
			details["user"] = v
		}
	case 4624: // Successful logon (filtered to RDP/LogonType=10 only by shouldDrop)
		if v, ok := details["target_user_name"]; ok {
			details["user"] = v
		}
		if v, ok := details["ip_address"]; ok {
			details["source_ip"] = v
		}
		if v, ok := details["logon_type"]; ok {
			details["logon_type"] = v
		}
	}
}

// toSnakeCase converts CamelCase Windows event field names to snake_case.
func toSnakeCase(s string) string {
	var result strings.Builder
	for i, r := range s {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				result.WriteByte('_')
			}
			result.WriteByte(byte(r + 32))
		} else {
			result.WriteRune(r)
		}
	}
	return result.String()
}
