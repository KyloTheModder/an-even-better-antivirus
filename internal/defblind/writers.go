package defblind

import (
	"encoding/binary"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// Writer is a program that made a change, as Windows named it.
type Writer struct {
	At  time.Time
	PID uint32
	// Created is the process's start time (FILETIME, 0 when the source
	// doesn't say): with it, a PID reused by another process since isn't
	// taken for the writer.
	Created int64
	Image   string // its program, where the source says ("" otherwise)
	// Object is what it wrote: the WMI method it called
	// ("MSFT_MpPreference::Add"), the registry value or the file.
	Object string
	How    string // how ABA knows, for the alert
}

// WMIActivity is Windows' WMI-Activity event tracing provider
// (Microsoft-Windows-WMI-Activity, {1418EF04-B0B4-4623-BF7E-D74AB47BBDAA}):
// its event 11 is a WMI call starting, with the calling process.
const (
	WMIActivityEvent = 11
)

// ParseWMICall reads WMI-Activity's event 11 (Operation_New) payload: a
// call into Defender's settings class (MSFT_MpPreference: Add-MpPreference,
// Set-MpPreference, or WMI directly) by a process on this PC. ok is false
// for every other call (WMI is busy all day: almost every event is
// something else).
//
// The payload, in the manifest's order: CorrelationId, GroupOperationId
// (uint32), OperationId (uint32), Operation, ClientMachine,
// ClientMachineFQDN, User, ClientProcessId (uint32),
// ClientProcessCreationTime (uint64 FILETIME), NamespaceName, IsLocal; the
// strings are UTF-16, each ending in a zero.
func ParseWMICall(at time.Time, d []byte) (w Writer, ok bool) {
	r := reader{b: d}
	r.str() // CorrelationId
	r.u32() // GroupOperationId
	r.u32() // OperationId
	op := r.str()
	if r.bad {
		return Writer{}, false
	}
	method, ok := mpMethod(op)
	if !ok {
		return Writer{}, false
	}
	r.str() // ClientMachine
	r.str() // ClientMachineFQDN
	user := r.str()
	pid := r.u32()
	created := r.u64()
	if r.bad || pid == 0 {
		return Writer{}, false
	}
	how := "it called Defender's settings (" + method + ") through WMI"
	if user != "" {
		how += " as " + user
	}
	return Writer{At: at, PID: pid, Created: int64(created), Object: method, How: how}, true
}

// mpMethod is "MSFT_MpPreference::Add" (or Set) from a WMI operation
// ("Start IWbemServices::ExecMethod - root\Microsoft\Windows\Defender :
// MSFT_MpPreference::Add"); ok false for anything else.
func mpMethod(op string) (string, bool) {
	low := strings.ToLower(op)
	if !strings.Contains(low, "execmethod") {
		return "", false
	}
	i := strings.Index(low, "msft_mppreference::")
	if i < 0 {
		return "", false
	}
	m := op[i:]
	switch strings.ToLower(m[len("msft_mppreference::"):]) {
	case "add", "set":
		return m, true
	}
	return "", false
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) u32() uint32 {
	if len(r.b) < 4 {
		r.bad = true
		return 0
	}
	v := binary.LittleEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *reader) u64() uint64 {
	if len(r.b) < 8 {
		r.bad = true
		return 0
	}
	v := binary.LittleEndian.Uint64(r.b)
	r.b = r.b[8:]
	return v
}

func (r *reader) str() string {
	var u []uint16
	for {
		if len(r.b) < 2 {
			r.bad = true
			return ""
		}
		c := binary.LittleEndian.Uint16(r.b)
		r.b = r.b[2:]
		if c == 0 {
			return string(utf16.Decode(u))
		}
		u = append(u, c)
	}
}

// Writers remembers the programs Windows lately named as writing what ABA
// watches, for a change noticed a moment later (each source has its own
// delay) to be tied to its writer.
type Writers struct {
	mu   sync.Mutex
	list []Writer
}

// keep is how long a writer is remembered, and maxWriters how many.
const (
	keep       = 2 * time.Minute
	maxWriters = 512
)

// Add remembers w.
func (ws *Writers) Add(w Writer) {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	now := time.Now()
	i := 0
	for i < len(ws.list) && (now.Sub(ws.list[i].At) > keep || len(ws.list)-i >= maxWriters) {
		i++
	}
	ws.list = append(ws.list[i:], w)
}

// Find is the latest writer remembered whose Object matches and that wrote
// from before to after at (the sources' clocks and delays differ a little).
func (ws *Writers) Find(at time.Time, before, after time.Duration, match func(object string) bool) (Writer, bool) {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	for i := len(ws.list) - 1; i >= 0; i-- {
		w := ws.list[i]
		if w.At.Before(at.Add(-before)) || w.At.After(at.Add(after)) {
			continue
		}
		if match(w.Object) {
			return w, true
		}
	}
	return Writer{}, false
}

// Wait is Find, trying again until wait has passed: the writer's event may
// come in after the change is noticed.
func (ws *Writers) Wait(at time.Time, before, after, wait time.Duration, match func(object string) bool) (Writer, bool) {
	deadline := time.Now().Add(wait)
	for {
		if w, ok := ws.Find(at, before, after, match); ok {
			return w, true
		}
		if time.Now().After(deadline) {
			return Writer{}, false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// RegistryWrite reads a Security 4657 event ("A registry value was
// modified"), given its EventData by name, for the program that wrote the
// value: Object is "HKLM\...\Key\Value". ok is false for a value deleted (or
// an event without a process).
func RegistryWrite(at time.Time, data map[string]string) (Writer, bool) {
	key := NativeKey(data["ObjectName"])
	pid := parseNum(data["ProcessId"])
	if key == "" || pid == 0 {
		return Writer{}, false
	}
	if t := data["OperationType"]; t == "%%1906" { // value deleted
		return Writer{}, false
	}
	obj := key + `\` + data["ObjectValueName"]
	how := "Windows' Security log names it as the program that wrote " + obj
	return Writer{At: at, PID: uint32(pid), Image: data["ProcessName"], Object: obj, How: how}, true
}

// FileWrite reads a Security 4663 event about one of the browsers' install
// folders (or a file in one), for the program that made a file there.
func FileWrite(at time.Time, object, image string, pid, mask uint32) (Writer, bool) {
	const addFile, writeData, appendData = 0x2, 0x2, 0x4 // (a folder's AddFile is a file's WriteData)
	if pid == 0 || mask&(addFile|writeData|appendData) == 0 {
		return Writer{}, false
	}
	return Writer{At: at, PID: pid, Image: image, Object: object,
		How: "Windows' Security log names it as the program that wrote to " + object}, true
}

// NativeKey turns a registry path as the Security log names it
// (\REGISTRY\MACHINE\SOFTWARE\...) into the usual form (HKLM\SOFTWARE\...).
func NativeKey(k string) string {
	low := strings.ToLower(k)
	switch {
	case strings.HasPrefix(low, `\registry\machine\`):
		return `HKLM\` + k[len(`\registry\machine\`):]
	case strings.HasPrefix(low, `\registry\user\`):
		return `HKU\` + k[len(`\registry\user\`):]
	}
	return k
}

func parseNum(s string) uint64 {
	s = strings.TrimSpace(s)
	base := 10
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		s, base = s[2:], 16
	}
	var v uint64
	for _, c := range s {
		var d uint64
		switch {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case base == 16 && c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		case base == 16 && c >= 'A' && c <= 'F':
			d = uint64(c-'A') + 10
		default:
			return 0
		}
		v = v*uint64(base) + d
	}
	return v
}
