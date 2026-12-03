package defblind

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/evtlog"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// Found is a change, with the program that made it where Windows named it.
type Found struct {
	Change Change
	Writer Writer
	Known  bool // Writer is named
	// Undo puts the change back, and says what it did (nil: nothing to put
	// back, as when Tamper Protection blocked it).
	Undo func() (string, error)
}

// Watcher watches for the changes (see the package comment). Set its
// fields, then Run it; the service hands it the writers Windows names
// (NoteWMI, NoteRegistry, NoteFile).
type Watcher struct {
	OnFound func(Found)
	Verify  func(path string) provenance.Result
	Logf    func(format string, args ...any)

	writers Writers
	mu      sync.Mutex
	watched map[string]context.CancelFunc // browser folders being watched (lower case)
	pending map[string]pendingFile        // files changed in them, to look at once they've settled
	checked map[string]time.Time          // files looked at, by their last change then
	status  map[string]string             // what's up with each part, for the health check
}

type pendingFile struct {
	browser Browser
	last    time.Time
	tries   int
}

// settleFor is how long a file in a browser's folder must go unchanged
// before it's checked (it's still being written meanwhile).
const settleFor = 2 * time.Second

// NoteWMI takes one of WMI-Activity's event 11 payloads (see ParseWMICall).
// It's called from event tracing's callback: quick.
func (w *Watcher) NoteWMI(at time.Time, d []byte) {
	if wr, ok := ParseWMICall(at, d); ok {
		w.writers.Add(wr)
	}
}

// NoteRegistry takes a Security 4657 event (its EventData by name), and
// reports whether it was one of the watch's (a value under the policies key).
func (w *Watcher) NoteRegistry(at time.Time, data map[string]string) bool {
	wr, ok := RegistryWrite(at, data)
	if !ok || !strings.HasPrefix(strings.ToLower(wr.Object), strings.ToLower(`HKLM\`+PoliciesKey+`\`)) {
		return false
	}
	w.writers.Add(wr)
	return true
}

// NoteFile takes a Security 4663 event, and reports whether it was about a
// browser's install folder (the watch's: then it's dealt with).
func (w *Watcher) NoteFile(at time.Time, object, image string, pid, mask uint32) bool {
	if _, _, ok := BrowserOf(object+`\x`, expand); !ok {
		return false
	}
	if wr, ok := FileWrite(at, object, image, pid, mask); ok {
		w.writers.Add(wr)
	}
	return true
}

func expand(p string) string {
	out := p
	for _, v := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
		val := os.Getenv(v)
		if v == "ProgramFiles" && val == "" {
			val = `C:\Program Files`
		}
		if val == "" {
			if strings.Contains(out, "%"+v+"%") {
				return ""
			}
			continue
		}
		out = strings.ReplaceAll(out, "%"+v+"%", val)
	}
	return out
}

func (w *Watcher) logf(format string, args ...any) {
	if w.Logf != nil {
		w.Logf("defender watch: "+format, args...)
	}
}

func (w *Watcher) setStatus(part, s string) {
	w.mu.Lock()
	if w.status == nil {
		w.status = map[string]string{}
	}
	w.status[part] = s
	w.mu.Unlock()
}

// Status says what each part is up to: "" for working, else why not.
func (w *Watcher) Status() map[string]string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := map[string]string{}
	for k, v := range w.status {
		out[k] = v
	}
	return out
}

// Run watches until ctx is done.
func (w *Watcher) Run(ctx context.Context) {
	w.mu.Lock()
	w.watched, w.pending, w.checked = map[string]context.CancelFunc{}, map[string]pendingFile{}, map[string]time.Time{}
	w.mu.Unlock()
	go w.defenderLoop(ctx)
	go w.policyLoop(ctx)
	go w.folderLoop(ctx)
}

// ---- Defender's own log ----

func (w *Watcher) defenderLoop(ctx context.Context) {
	said := ""
	for ctx.Err() == nil {
		sub, err := evtlog.Subscribe(DefenderChannel, DefenderQuery, "")
		if err != nil {
			if err.Error() != said {
				w.logf("can't read Defender's log: %v (trying again)", err)
				said = err.Error()
			}
			w.setStatus("defender", "can't read Defender's log: "+err.Error())
			sleep(ctx, 30*time.Second)
			continue
		}
		w.setStatus("defender", "")
		said = ""
		err = sub.Run(ctx, func(x string) {
			for _, c := range ParseDefender(x) {
				go w.resolve(c)
			}
		})
		sub.Close()
		if ctx.Err() == nil {
			w.logf("Defender's log: %v (reading it again)", err)
			sleep(ctx, 2*time.Second)
		}
	}
}

// ---- Policies ----

func baselineFile() string { return filepath.Join(paths.DataDir(), "defender-watch.json") }

func loadBaseline() (Values, bool) {
	b, err := os.ReadFile(baselineFile())
	if err != nil {
		return nil, false
	}
	var v Values
	if json.Unmarshal(b, &v) != nil {
		return nil, false
	}
	return v, true
}

func saveBaseline(v Values) {
	if b, err := json.Marshal(v); err == nil {
		tmp := baselineFile() + ".part"
		if os.WriteFile(tmp, b, 0o600) == nil {
			os.Rename(tmp, baselineFile())
		}
	}
}

// ReadPolicies reads the policy values the watch looks at.
func ReadPolicies() Values {
	out := Values{}
	keys := append([]string(nil), PolicyKeys...)
	for _, b := range Browsers {
		keys = append(keys, b.Policy)
	}
	for _, key := range keys {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			continue
		}
		names, _ := k.ReadValueNames(0)
		for _, n := range names {
			p := `HKLM\` + key + `\` + n
			if !Watched(p) {
				continue
			}
			if s, _, err := k.GetStringValue(n); err == nil {
				out[p] = s
			} else if d, _, err := k.GetIntegerValue(n); err == nil {
				out[p] = strconv.FormatUint(d, 10)
			} else {
				out[p] = "?"
			}
		}
		k.Close()
	}
	return out
}

func (w *Watcher) policyLoop(ctx context.Context) {
	// (Its own thread: Windows ties a change notice to the thread that
	// asked for it, unless told not to, which older Windows can't be.)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	old, had := loadBaseline()
	now := ReadPolicies()
	if had {
		// Made while ABA wasn't running (the service stopped, a restart).
		for _, c := range Diff(old, now, time.Now()) {
			go w.resolve(c)
		}
	} else {
		for _, c := range Bad(now) {
			w.logf("already in place when the watch began: %s (%s)", c.What, c.Setting)
		}
	}
	saveBaseline(now)
	old = now
	for ctx.Err() == nil {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, PoliciesKey, registry.NOTIFY|registry.WOW64_64KEY)
		if err != nil {
			w.setStatus("policies", "can't watch the policies: "+err.Error())
			sleep(ctx, time.Minute)
			continue
		}
		ev, err := windows.CreateEvent(nil, 0, 0, nil)
		if err != nil {
			k.Close()
			sleep(ctx, time.Minute)
			continue
		}
		w.setStatus("policies", "")
		for ctx.Err() == nil {
			// Re-arm before reading, so a change made meanwhile isn't missed.
			const filter = windows.REG_NOTIFY_CHANGE_NAME | windows.REG_NOTIFY_CHANGE_LAST_SET | windows.REG_NOTIFY_THREAD_AGNOSTIC
			if err := windows.RegNotifyChangeKeyValue(windows.Handle(k), true, filter, ev, true); err != nil {
				w.setStatus("policies", "can't watch the policies: "+err.Error())
				sleep(ctx, 5*time.Second) // don't spin
				break
			}
			now := ReadPolicies()
			if !maps.Equal(old, now) {
				for _, c := range Diff(old, now, time.Now()) {
					go w.resolve(c)
				}
				old = now
				saveBaseline(now)
			}
			if !waitEvent(ctx, ev) {
				break
			}
			// (A tool sets several values in a row: once they're all in.)
			sleep(ctx, 300*time.Millisecond)
		}
		windows.CloseHandle(ev)
		k.Close()
	}
}

// waitEvent waits for ev or ctx, and reports whether ev came.
func waitEvent(ctx context.Context, ev windows.Handle) bool {
	for ctx.Err() == nil {
		r, err := windows.WaitForSingleObject(ev, 1000)
		if err != nil {
			return false
		}
		if r == windows.WAIT_OBJECT_0 {
			return true
		}
	}
	return false
}

// ---- The browsers' install folders ----

func (w *Watcher) folderLoop(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	look := time.Now()
	w.rewatch(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if now.Sub(look) > 5*time.Minute {
				look = now
				w.rewatch(ctx) // a browser installed since
			}
			w.settled(now)
		}
	}
}

// rewatch starts watching every browser folder there is and isn't watched.
func (w *Watcher) rewatch(ctx context.Context) {
	n := 0
	for _, b := range Browsers {
		for _, d := range b.Dirs {
			dir := expand(d)
			if dir == "" {
				continue
			}
			if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
				continue
			}
			n++
			w.mu.Lock()
			_, on := w.watched[strings.ToLower(dir)]
			w.mu.Unlock()
			if !on {
				go w.watchDir(ctx, b, dir)
			}
		}
	}
	if n == 0 {
		w.setStatus("folders", "")
	}
}

func (w *Watcher) watchDir(ctx context.Context, b Browser, dir string) {
	key := strings.ToLower(dir)
	cctx, cancel := context.WithCancel(ctx)
	w.mu.Lock()
	if _, on := w.watched[key]; on {
		w.mu.Unlock()
		cancel()
		return
	}
	w.watched[key] = cancel
	w.mu.Unlock()
	defer func() {
		cancel()
		w.mu.Lock()
		delete(w.watched, key)
		w.mu.Unlock()
	}()
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return
	}
	h, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		w.setStatus("folders", "can't watch "+dir+": "+err.Error())
		return
	}
	defer windows.CloseHandle(h)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-cctx.Done():
			windows.CancelIoEx(h, nil)
		case <-stop:
		}
	}()
	w.setStatus("folders", "")
	w.logf("watching %s's install folder %s", b.Name, dir)
	buf := make([]uint64, 8192) // 64 KB, aligned as Windows wants
	for cctx.Err() == nil {
		var n uint32
		const mask = windows.FILE_NOTIFY_CHANGE_FILE_NAME | windows.FILE_NOTIFY_CHANGE_LAST_WRITE | windows.FILE_NOTIFY_CHANGE_SIZE
		err := windows.ReadDirectoryChanges(h, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)*8), true, mask, &n, nil, 0)
		if err != nil {
			if cctx.Err() == nil {
				w.logf("watching %s: %v (watching it again in a while)", dir, err)
			}
			return
		}
		if n == 0 {
			// Too much at once (an update): every program in it is looked
			// at again.
			w.sweep(b, dir)
			continue
		}
		raw := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), int(n))
		for off := 0; off+12 <= len(raw); {
			next := *(*uint32)(unsafe.Pointer(&raw[off]))
			action := *(*uint32)(unsafe.Pointer(&raw[off+4]))
			ln := *(*uint32)(unsafe.Pointer(&raw[off+8]))
			if off+12+int(ln) > len(raw) {
				break
			}
			name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&raw[off+12])), int(ln)/2))
			switch action {
			case windows.FILE_ACTION_ADDED, windows.FILE_ACTION_MODIFIED, windows.FILE_ACTION_RENAMED_NEW_NAME:
				w.touched(b, filepath.Join(dir, name))
			}
			if next == 0 {
				break
			}
			off += int(next)
		}
	}
}

func (w *Watcher) touched(b Browser, path string) {
	w.mu.Lock()
	p := w.pending[path]
	p.browser, p.last = b, time.Now()
	w.pending[path] = p
	w.mu.Unlock()
}

// sweep looks at every program in dir again (after the folder's notices
// overflowed).
func (w *Watcher) sweep(b Browser, dir string) {
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			w.touched(b, p)
		}
		return nil
	})
}

// settled checks the files that have stopped changing.
func (w *Watcher) settled(now time.Time) {
	type item struct {
		path string
		p    pendingFile
	}
	var due []item
	w.mu.Lock()
	for path, p := range w.pending {
		if now.Sub(p.last) >= settleFor {
			due = append(due, item{path, p})
			delete(w.pending, path)
		}
	}
	w.mu.Unlock()
	sort.Slice(due, func(i, j int) bool { return due[i].path < due[j].path })
	for _, it := range due {
		fi, err := os.Stat(it.path)
		if err != nil || fi.IsDir() {
			continue
		}
		w.mu.Lock()
		seen, ok := w.checked[strings.ToLower(it.path)]
		w.mu.Unlock()
		if ok && seen.Equal(fi.ModTime()) {
			continue
		}
		if !IsProgram(it.path) {
			continue
		}
		sig := w.Verify(it.path)
		if sig.NotItsDoing() && it.p.tries < 5 {
			// (Couldn't be checked just then: once more in a moment.)
			it.p.tries++
			it.p.last = now
			w.mu.Lock()
			w.pending[it.path] = it.p
			w.mu.Unlock()
			continue
		}
		w.mu.Lock()
		if len(w.checked) > 20000 {
			w.checked = map[string]time.Time{}
		}
		w.checked[strings.ToLower(it.path)] = fi.ModTime()
		w.mu.Unlock()
		if it.p.browser.Vouched(sig) {
			continue
		}
		go w.resolve(BrowserFile(it.p.browser, it.path, sig, fi.ModTime()))
	}
}

// ---- Who did it, and how to put it back ----

// resolve finds the program that made c, and hands it on.
func (w *Watcher) resolve(c Change) {
	f := Found{Change: c}
	const wait = 4 * time.Second
	switch {
	case c.Kind == KindBrowserFile:
		dir := strings.ToLower(filepath.Dir(c.Target))
		f.Writer, f.Known = w.writers.Wait(c.At, 10*time.Minute, time.Minute, wait, func(o string) bool {
			lo := strings.ToLower(o)
			return lo == strings.ToLower(c.Target) || lo == dir || strings.HasPrefix(dir, lo+`\`)
		})
	case c.Policy:
		f.Writer, f.Known = w.writers.Wait(c.At, 30*time.Second, 10*time.Second, wait, func(o string) bool {
			return strings.EqualFold(o, c.Setting)
		})
	default:
		f.Writer, f.Known = w.writers.Wait(c.At, 30*time.Second, 5*time.Second, wait, func(o string) bool {
			lo := strings.ToLower(o)
			if c.Kind == KindProtection {
				return lo == "msft_mppreference::set"
			}
			return lo == "msft_mppreference::add" || lo == "msft_mppreference::set"
		})
	}
	f.Undo = undoFor(c)
	who := "a program ABA couldn't name"
	if f.Known {
		who = fmt.Sprintf("pid %d %s", f.Writer.PID, f.Writer.Image)
	}
	w.logf("%s %s (%s)", who, c.What, c.Setting)
	if w.OnFound != nil {
		w.OnFound(f)
	}
}

// undoFor is how to put c back (nil when there's nothing to).
func undoFor(c Change) func() (string, error) {
	switch {
	case c.Blocked && !c.Policy:
		return nil
	case c.Kind == KindBrowserFile:
		return func() (string, error) { return quarantine(c.Target) }
	case c.Policy:
		return func() (string, error) {
			if err := deletePolicyValue(c.Setting); err != nil {
				return "", err
			}
			return "deleted the policy value it set (" + c.Setting + ")", nil
		}
	case c.Kind == KindExclusion:
		return func() (string, error) {
			if err := removeExclusion(c.ExclusionType, c.Target); err != nil {
				return "", err
			}
			return "took the exclusion for " + c.Target + " off Defender's list", nil
		}
	case c.Kind == KindProtection:
		name := c.Setting
		if i := strings.LastIndex(name, `\`); i >= 0 {
			name = name[i+1:]
		}
		return func() (string, error) {
			if err := protectionOn(name); err != nil {
				return "", err
			}
			return "switched Defender's " + c.Target + " back on", nil
		}
	}
	return nil
}

// deletePolicyValue deletes the value at setting (HKLM\key\name).
func deletePolicyValue(setting string) error {
	key, name := splitPath(setting)
	k, ok := strings.CutPrefix(key, `HKLM\`)
	if !ok || name == "" || !strings.HasPrefix(strings.ToLower(k), strings.ToLower(PoliciesKey+`\`)) {
		return fmt.Errorf("not a policy value: %s", setting)
	}
	h, err := registry.OpenKey(registry.LOCAL_MACHINE, k, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer h.Close()
	if err := h.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

// QuarantineDir is where ABA moves a file it took out of a browser's
// install folder.
func QuarantineDir() string { return filepath.Join(paths.EvidenceDir(), "moved") }

// quarantine moves file out of the browser's folder into ABA's (where only
// administrators can get at it), renamed so it can't be run by its name.
func quarantine(file string) (string, error) {
	dir := QuarantineDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	to := filepath.Join(dir, time.Now().Format("20060102-150405")+"-"+filepath.Base(file)+".removed")
	if err := os.Rename(file, to); err == nil {
		return "moved " + filepath.Base(file) + " out of the browser's folder, to " + to, nil
	}
	// (Another volume, or held open: copied, and the original deleted at
	// the next restart if it can't be now.)
	from, _ := windows.UTF16PtrFromString(file)
	dst, _ := windows.UTF16PtrFromString(to)
	if err := windows.MoveFileEx(from, dst, windows.MOVEFILE_COPY_ALLOWED|windows.MOVEFILE_REPLACE_EXISTING); err == nil {
		return "moved " + filepath.Base(file) + " out of the browser's folder, to " + to, nil
	}
	if err := windows.MoveFileEx(from, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT); err != nil {
		return "", fmt.Errorf("couldn't move it, nor have Windows delete it at the next restart: %w", err)
	}
	return filepath.Base(file) + " is in use: Windows deletes it at the next restart", nil
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// ---- Audit rules ----

// EnsureAudit switches on what names the writers: the Registry audit
// subcategory (its setting before kept for uninstall), and ABA's audit
// rules on the policies key and every browser install folder there is.
// It reports what's missing ("" for nothing), and whether it had to put
// anything back that had been there before (taken away since).
func EnsureAudit(first bool) (problem string, repaired bool) {
	var problems []string
	cur, err := winsec.SubcategoryAudit(winsec.RegistryAuditGUID)
	if err != nil {
		problems = append(problems, "registry auditing: "+err.Error())
	} else if cur&winsec.AuditSuccess == 0 {
		config.UpdateState(func(st *config.State) error {
			if st.RegistryAuditOriginal == nil {
				c := cur
				st.RegistryAuditOriginal = &c
			}
			return nil
		})
		if err := winsec.SetSubcategoryAudit(winsec.RegistryAuditGUID, cur|winsec.AuditSuccess); err != nil {
			problems = append(problems, "registry auditing: "+err.Error())
		} else if !first {
			repaired = true
		}
	}
	key := `MACHINE\` + PoliciesKey
	if ok, err := winsec.PolicyAudit.Has(key); err != nil {
		problems = append(problems, "policies: "+err.Error())
	} else if !ok {
		if err := winsec.PolicyAudit.Set(key); err != nil {
			problems = append(problems, "policies: "+err.Error())
		} else if !first {
			repaired = true
		}
	}
	for _, d := range BrowserDirs() {
		if ok, err := winsec.BrowserFolderAudit.Has(d); err != nil {
			problems = append(problems, d+": "+err.Error())
		} else if !ok {
			if err := winsec.BrowserFolderAudit.Set(d); err != nil {
				problems = append(problems, d+": "+err.Error())
			}
			// (A browser installed since the last look gets its rule now:
			// nothing was taken away.)
		}
	}
	return strings.Join(problems, "; "), repaired
}

// BrowserDirs are the browsers' install folders there are.
func BrowserDirs() []string {
	var out []string
	for _, b := range Browsers {
		for _, d := range b.Dirs {
			dir := expand(d)
			if dir == "" {
				continue
			}
			if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
				out = append(out, dir)
			}
		}
	}
	return out
}

// Remove takes the watch's audit rules off again and puts the Registry
// audit subcategory back as it was (uninstall).
func Remove() (string, error) {
	var first error
	keep := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	keep(winsec.PolicyAudit.Clear(`MACHINE\` + PoliciesKey))
	n := 0
	for _, d := range BrowserDirs() {
		keep(winsec.BrowserFolderAudit.Clear(d))
		n++
	}
	st, err := config.LoadState()
	if err == nil && st.RegistryAuditOriginal != nil {
		keep(winsec.SetSubcategoryAudit(winsec.RegistryAuditGUID, *st.RegistryAuditOriginal))
	}
	os.Remove(baselineFile())
	return fmt.Sprintf("the policies key and %d browser folder(s)", n), first
}
