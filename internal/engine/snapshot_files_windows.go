package engine

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// procStart is a process's create time as procinfo.CreateTime gives it (a
// FILETIME) as a time.
func procStart(ct int64) time.Time { return fileTime(ct) }

// fileFacts looks at path for its attributes only (which neither waits on
// nor breaks an oplock, ABA's own on a bait included) the safe way: a local
// drive, through links in the folders on the way only to other local
// folders, never a link at its end (safefile.FileAttrs). Not ok for
// anything but a plain file.
func fileFacts(path string) (fileInfo, bool) {
	a, ok := safefile.FileAttrs(path)
	if !ok {
		return fileInfo{}, false
	}
	return fileInfo{size: a.Size, mtime: a.Written, born: a.Created, id: a.ID}, true
}

// dirBorn is when the plain folder at path was made, reached the same way.
func dirBorn(path string) (time.Time, bool) { return safefile.DirCreated(path) }
