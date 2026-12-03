package undo

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Meta is what a directory listing says about an entry, without opening it.
type Meta struct {
	Name    string
	Dir     bool
	Regular bool
	Size    int64
	Mod     time.Time
	Change  time.Time // NTFS change time / Unix ctime (zero: unknown)
	Birth   time.Time // when it was made (zero: unknown)
	// Skip: never read or written by a restore (a link, a junction, a
	// cloud-only file, a system file), and why.
	Skip string
	// Attrs: Windows' file attributes (0 elsewhere).
	Attrs uint32
	// ID is the file's identity (paths.FileID's form: Windows' volume serial
	// and file index; device and inode elsewhere), from the listing.
	ID string
}

// changed is the latest of its times: ransomware that puts the modified
// time back still moves the change time.
func (m Meta) changed() time.Time {
	if m.Change.After(m.Mod) {
		return m.Change
	}
	return m.Mod
}

// born is when it appeared (its change time where creation isn't known).
func (m Meta) born() time.Time {
	if !m.Birth.IsZero() {
		return m.Birth
	}
	return m.changed()
}

// junk: the system's own notes about a folder (Finder's view settings,
// Explorer's thumbnails and folder settings): never part of a restore.
var junk = map[string]bool{".ds_store": true, "thumbs.db": true, "desktop.ini": true, "icon\r": true, ".localized": true}

// Kinds of plan item.
const (
	KindDamaged = "damaged" // changed while it ran: restored, the damaged one kept renamed
	KindMissing = "missing" // gone while it ran: restored
	KindBefore  = "before"  // changed before it started: left alone
	KindAfter   = "after"   // changed after it was stopped: left alone
	KindUnsure  = "unsure"  // changed while it ran, but doesn't look encrypted: left alone unless asked
	KindNew     = "new"     // appeared while it ran (encrypted copies, ransom notes): left where it is
	KindGone    = "gone"    // missing, but its folder didn't change while it ran: left alone
	KindSkipped = "skipped" // never touched (a link, a cloud-only file...)
	KindDiffers = "differs" // (no catch) differs from the copy: restored
)

// Item is one file in a plan.
type Item struct {
	Path string `json:"path"` // where it belongs (or is)
	Kind string `json:"kind"`
	// Size and Was: the copy's version (what a restore brings back).
	Size int64     `json:"size,omitempty"`
	Was  time.Time `json:"was,omitzero"`
	// Now, NowSize: when the file there now last changed, and its size.
	Now     time.Time `json:"now,omitzero"`
	NowSize int64     `json:"nowSize,omitempty"`
	Copy    string    `json:"copy,omitempty"` // the copy's ID
	Why     string    `json:"why,omitempty"`
}

// Plan is what a restore would do: the dry run.
type Plan struct {
	Alert   string    `json:"alert,omitempty"`
	Program string    `json:"program,omitempty"`
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Stopped bool      `json:"stopped"`
	// Manual: no catch; everything that differs from the copy.
	Manual bool `json:"manual,omitempty"`
	// Copies are the copies it restores from (one per disk).
	Copies  []Copy   `json:"copies"`
	Restore []Item   `json:"restore"`
	Unsure  []Item   `json:"unsure"`
	Kept    []Item   `json:"kept"`
	New     []Item   `json:"new"`
	Skipped []Item   `json:"skipped"`
	Counts  Counts   `json:"counts"`
	Notes   []string `json:"notes"`
	// Roots: the folders it looked in, each with its identity then: a
	// restore writes only into those very folders.
	Roots []RootInfo `json:"roots"`
	// Digest sums up what a restore would do (the copies, the folders and
	// every file in Restore and Unsure): a restore made from the preview
	// passes it, and is refused if a fresh plan differs.
	Digest string `json:"digest"`
	// Truncated: the lists hold the first MaxListed of each; the counts are
	// complete. Incomplete: the scan stopped at MaxScan entries.
	Truncated  bool `json:"truncated,omitempty"`
	Incomplete bool `json:"incomplete,omitempty"`
	Scanned    int  `json:"scanned"`
}

// Counts are how many of each, and the bytes to restore.
type Counts struct {
	Restore int   `json:"restore"`
	Bytes   int64 `json:"bytes"`
	Unsure  int   `json:"unsure"`
	Kept    int   `json:"kept"`
	New     int   `json:"new"`
	Skipped int   `json:"skipped"`
}

// Limits.
const (
	MaxListed = 2000
	MaxScan   = 2_000_000
)

// Input is what a plan is made from.
type Input struct {
	Roots []string
	// Person: whose folders they are (Windows SID, Unix uid); Moved: a root
	// that's a folder of theirs outside their profile (Documents on D:\),
	// which must be theirs (see checkRoot).
	Person string
	Moved  func(root string) bool
	Skip   func(path string) bool // outside the scope (apps' data)
	Bait   func(path string) bool // ABA's bait: never read or written
	// BaitIDs: the files that are baits whatever they're called now (a bait
	// renamed or moved by the attack, a hard link to one): never read or
	// written either. Filled in by MakePlan from Bait and FormerIDs.
	BaitIDs map[string]bool
	// BaitPaths: where the baits are (or were). Their identity in the copy
	// is added to BaitIDs too: a bait the attack renamed after the copy is
	// the same file, under its new name.
	BaitPaths []string
	// From, To: when the program started and was stopped (To plus Grace is
	// the end of the window). Manual: no catch, From is the copy's time.
	From, To time.Time
	Manual   bool
	// Only: just these files or folders (empty: everything in Roots).
	Only []string
	// Open is the copy of each root's volume (nil Reader: none).
	Open func(root string) (Copy, Reader)
	// List, Peek: the system's (tests replace them).
	List func(dir string) ([]Meta, error)
	Peek func(path string) ([]byte, error)
}

type planner struct {
	in   Input
	plan *Plan
	end  time.Time
	cp   Copy
	rd   Reader
}

// MakePlan compares each root with its copy (see docs/ransomware-undo.md,
// "Undo after a catch").
func MakePlan(in Input, p *Plan) {
	if in.List == nil {
		in.List = listDir
	}
	pl0 := &rooted{roots: map[string]*os.Root{}}
	defer pl0.close()
	if in.Peek == nil {
		in.Peek = pl0.peek
	}
	if in.Moved == nil {
		in.Moved = func(string) bool { return false }
	}
	if in.Skip == nil {
		in.Skip = func(string) bool { return false }
	}
	if in.Bait == nil {
		in.Bait = func(string) bool { return false }
	}
	if in.BaitIDs == nil {
		in.BaitIDs = map[string]bool{}
	}
	p.Restore, p.Unsure, p.Kept, p.New, p.Skipped = []Item{}, []Item{}, []Item{}, []Item{}, []Item{}
	if p.Copies == nil {
		p.Copies = []Copy{}
	}
	if p.Notes == nil {
		p.Notes = []string{}
	}
	p.Roots = []RootInfo{}
	pl := &planner{in: in, plan: p, end: in.To.Add(Grace)}
	seen := map[string]bool{}
	for _, root := range in.Roots {
		// A root that's a junction or link, or a moved one that isn't the
		// person's, isn't looked in (nor restored into).
		ri := RootInfo{Path: root, Moved: in.Moved(root)}
		id, err := checkRoot(root, in.Person, ri.Moved)
		if err != nil {
			p.Notes = append(p.Notes, "Not looked in: "+err.Error())
			continue
		}
		ri.ID = id
		cp, rd := in.Open(root)
		if rd == nil {
			continue
		}
		p.Roots = append(p.Roots, ri)
		pl0.add(ri, in.Person)
		pl0.addCopy(rd.Path(root))
		if !seen[cp.ID] {
			seen[cp.ID] = true
			p.Copies = append(p.Copies, cp)
		}
		pl.cp, pl.rd = cp, rd
		pl.baitIDs(root)
		pl.walk(root, rd.Path(root), true, false)
	}
	for _, l := range [][]Item{p.Restore, p.Unsure, p.Kept, p.New, p.Skipped} {
		sort.Slice(l, func(i, j int) bool { return strings.ToLower(l[i].Path) < strings.ToLower(l[j].Path) })
	}
	p.Digest = p.digest()
}

// digest sums up what a restore of p would do.
func (p *Plan) digest() string {
	var ids []string
	for _, c := range p.Copies {
		ids = append(ids, c.ID)
	}
	b, _ := json.Marshal(struct {
		Copies  []string
		Roots   []RootInfo
		Restore []Item
		Unsure  []Item
		Counts  Counts
	}{ids, p.Roots, p.Restore, p.Unsure, p.Counts})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// rooted reads files under the plan's folders and copies through os.Root,
// so a folder swapped for a junction or link after the listing isn't
// followed out of them.
type rooted struct {
	roots map[string]*os.Root
}

func (r *rooted) add(ri RootInfo, person string) {
	if rt, err := openRoot(ri, person); err == nil {
		r.roots[ri.Path] = rt
	}
}

func (r *rooted) addCopy(path string) {
	if _, ok := r.roots[path]; ok || path == "" {
		return
	}
	if rt, err := os.OpenRoot(path); err == nil {
		r.roots[path] = rt
	}
}

func (r *rooted) close() {
	for _, rt := range r.roots {
		rt.Close()
	}
}

// peek reads the first bytes of path, through the root it's under (and
// not at all if it's under none).
func (r *rooted) peek(path string) ([]byte, error) {
	best := ""
	for base := range r.roots {
		if within(path, base) && len(base) > len(best) {
			best = base
		}
	}
	if best == "" {
		return nil, errors.New("outside the folders looked in")
	}
	rel, err := filepath.Rel(best, path)
	if err != nil {
		return nil, err
	}
	f, err := r.roots[best].OpenFile(rel, os.O_RDONLY|oNoFollow, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, PeekSize)
	n, err := io.ReadFull(f, b)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return b[:n], nil
}

// baitIDs adds the identity of each bait in root, as the copy and the
// folder now list it (nothing is opened), to BaitIDs.
func (pl *planner) baitIDs(root string) {
	byDir := map[string][]string{}
	for _, b := range pl.in.BaitPaths {
		if within(b, root) {
			byDir[filepath.Dir(b)] = append(byDir[filepath.Dir(b)], filepath.Base(b))
		}
	}
	for dir, names := range byDir {
		for _, d := range []string{dir, pl.rd.Path(dir)} {
			if d == "" {
				continue
			}
			ms, err := pl.in.List(d)
			if err != nil {
				continue
			}
			for _, m := range ms {
				for _, n := range names {
					if m.ID != "" && key(m.Name) == key(n) {
						pl.in.BaitIDs[m.ID] = true
					}
				}
			}
		}
	}
}

// wanted reports whether path is in the restore's part (Only), or leads to it.
func (pl *planner) wanted(path string, dir bool) bool {
	if len(pl.in.Only) == 0 {
		return true
	}
	for _, o := range pl.in.Only {
		if within(path, o) || (dir && within(o, path)) {
			return true
		}
	}
	return false
}

func (pl *planner) inWindow(t time.Time) bool {
	if pl.in.Manual {
		return t.After(pl.cp.Created) || t.Equal(pl.cp.Created)
	}
	return !t.Before(pl.in.From) && !t.After(pl.end)
}

func (pl *planner) add(list *[]Item, n *int, it Item) {
	it.Copy = pl.cp.ID
	*n++
	if len(*list) < MaxListed {
		*list = append(*list, it)
	} else {
		pl.plan.Truncated = true
	}
}

// walk compares live (a folder there now, or one that's gone) with its
// copy. folderChanged: the nearest folder that's still there changed while
// it ran (a gone file was deleted or renamed by it).
func (pl *planner) walk(live, copyDir string, liveThere, folderChanged bool) {
	if pl.plan.Incomplete {
		return
	}
	lives := map[string]Meta{}
	copies := map[string]Meta{}
	if liveThere {
		if es, err := pl.in.List(live); err == nil {
			for _, e := range es {
				lives[key(e.Name)] = e
			}
		}
	}
	if copyDir != "" {
		if es, err := pl.in.List(copyDir); err == nil {
			for _, e := range es {
				copies[key(e.Name)] = e
			}
		}
	}
	names := make([]string, 0, len(copies)+len(lives))
	for k := range copies {
		names = append(names, k)
	}
	for k := range lives {
		if _, ok := copies[k]; !ok {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	for _, k := range names {
		pl.plan.Scanned++
		if pl.plan.Scanned > MaxScan {
			pl.plan.Incomplete = true
			return
		}
		c, inCopy := copies[k]
		l, isLive := lives[k]
		name := l.Name
		if !isLive {
			name = c.Name
		}
		path := filepath.Join(live, name)
		cpath := ""
		if inCopy {
			cpath = filepath.Join(copyDir, c.Name)
		}
		if junk[strings.ToLower(name)] || pl.in.Skip(path) || pl.in.Bait(path) || (isLive && l.ID != "" && pl.in.BaitIDs[l.ID]) || (inCopy && c.ID != "" && pl.in.BaitIDs[c.ID]) {
			continue
		}
		switch {
		case (inCopy && c.Dir) || (!inCopy && isLive && l.Dir):
			if !pl.wanted(path, true) {
				continue
			}
			if isLive && !l.Dir {
				pl.skip(path, c, "a file is where this folder was")
				continue
			}
			if isLive && l.Skip != "" || inCopy && c.Skip != "" {
				continue // a link or junction: never followed
			}
			changed := folderChanged
			if isLive {
				changed = pl.inWindow(l.changed())
			}
			if !inCopy && !pl.inWindow(l.born()) {
				continue // a folder of yours from before: nothing in it is in the copy
			}
			pl.walk(path, cpath, isLive, changed)
		default:
			if !pl.wanted(path, false) {
				continue
			}
			pl.file(path, cpath, c, inCopy, l, isLive, folderChanged)
		}
	}
}

func (pl *planner) skip(path string, m Meta, why string) {
	pl.add(&pl.plan.Skipped, &pl.plan.Counts.Skipped, Item{Path: path, Kind: KindSkipped, Size: m.Size, Was: m.Mod, Why: why})
}

func (pl *planner) file(path, cpath string, c Meta, inCopy bool, l Meta, isLive bool, folderChanged bool) {
	p := pl.plan
	switch {
	case !inCopy:
		// Only there now.
		if l.Regular && l.Skip == "" && !pl.in.Manual && pl.inWindow(l.born()) {
			pl.add(&p.New, &p.Counts.New, Item{Path: path, Kind: KindNew, Now: l.born(), NowSize: l.Size,
				Why: "appeared while it ran (an encrypted copy, or its note)"})
		}
		return
	case !c.Regular || c.Skip != "":
		if c.Skip != "" && isLive && l.changed().After(pl.cp.Created) {
			pl.skip(path, c, c.Skip)
		}
		return
	case isLive && (l.Dir || !l.Regular || l.Skip != ""):
		if pl.inWindow(l.changed()) {
			why := l.Skip
			if why == "" {
				why = "something else is in its place now"
			}
			pl.skip(path, c, why)
		}
		return
	}
	it := Item{Path: path, Size: c.Size, Was: c.Mod}
	if !isLive {
		if pl.in.Manual || folderChanged {
			it.Kind, it.Why = KindMissing, "deleted or renamed while it ran"
			if pl.in.Manual {
				it.Kind, it.Why = KindDiffers, "not there now"
			}
			pl.restore(it)
			return
		}
		it.Kind, it.Why = KindGone, "gone, but its folder didn't change while it ran (deleted before, or after)"
		pl.add(&p.Kept, &p.Counts.Kept, it)
		return
	}
	it.Now, it.NowSize = l.changed(), l.Size
	if l.Size == c.Size && l.Mod.Equal(c.Mod) && !pl.inWindow(l.Change) {
		return // untouched
	}
	if l.Size == c.Size && l.Mod.Equal(c.Mod) && pl.same(path, cpath, c.Size) {
		return // only its details changed (a rename back, its permissions)
	}
	t := l.changed()
	switch {
	case pl.in.Manual:
		it.Kind, it.Why = KindDiffers, "differs from the copy"
		pl.restore(it)
	case t.Before(pl.in.From):
		it.Kind, it.Why = KindBefore, "changed before it started (your own change, kept)"
		pl.add(&p.Kept, &p.Counts.Kept, it)
	case t.After(pl.end):
		it.Kind, it.Why = KindAfter, "changed after it was stopped (your own work since, kept)"
		pl.add(&p.Kept, &p.Counts.Kept, it)
	case pl.scrambled(path, cpath):
		it.Kind, it.Why = KindDamaged, "changed while it ran, and scrambled"
		pl.restore(it)
	default:
		it.Kind, it.Why = KindUnsure, "changed while it ran, but doesn't look encrypted"
		pl.add(&p.Unsure, &p.Counts.Unsure, it)
	}
}

func (pl *planner) restore(it Item) {
	pl.add(&pl.plan.Restore, &pl.plan.Counts.Restore, it)
	pl.plan.Counts.Bytes += it.Size
}

// same reports whether a file's first bytes are the same as its copy's
// (only asked when its size and modified time are too).
func (pl *planner) same(path, cpath string, size int64) bool {
	a, err1 := pl.in.Peek(path)
	b, err2 := pl.in.Peek(cpath)
	return err1 == nil && err2 == nil && bytes.Equal(a, b)
}

// scrambled reports whether a file that changed while ransomware ran looks
// encrypted next to its copy: its first bytes (where a file's format is
// written) aren't the copy's any more, or it has turned to noise. One that
// can't be read (held by the frozen program) counts as scrambled.
func (pl *planner) scrambled(path, cpath string) bool {
	now, err := pl.in.Peek(path)
	if err != nil {
		return true
	}
	was, err := pl.in.Peek(cpath)
	if err != nil || len(was) == 0 {
		return true
	}
	n := min(8, len(was), len(now))
	if n < min(8, len(was)) || !bytes.Equal(now[:n], was[:n]) {
		return true
	}
	return entropy(now) >= 7.2 && entropy(was) < 6.5
}

// PeekSize is how much of a file is looked at.
const PeekSize = 4096

// entropy is the bits per byte of b (8: noise, as encrypted data is).
func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var n [256]int
	for _, c := range b {
		n[c]++
	}
	e := 0.0
	for _, k := range n {
		if k > 0 {
			p := float64(k) / float64(len(b))
			e -= p * math.Log2(p)
		}
	}
	return e
}

var _ = fs.ModeSymlink
