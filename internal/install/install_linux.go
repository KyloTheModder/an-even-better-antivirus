package install

// What installing takes on Linux beyond the shared plan: finding out who is
// being protected (the person who ran sudo, not root), checking that this
// kernel can watch files, and the `aba` link on the PATH.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/fanwatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/people"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/selinux"
)

// CurrentUser is the person being protected: the person at this computer,
// not root (whom the installer runs as) or an administrator whose password
// was typed for them (see package people).
func CurrentUser() (config.UserInfo, error) { return people.Current() }

// cleanupSteps: no earlier generations of ABA on Linux to clear away.
func cleanupSteps() []Step { return nil }

// detectionSteps check what Linux needs to notice a bait being opened and to
// keep a program frozen. Nothing has to be switched on, so there is nothing
// to remember for uninstall; this only says early, and plainly, when a
// kernel can't do it.
func detectionSteps() []Step {
	return []Step{{Name: "Checking that this kernel can watch files", Run: func() (string, error) {
		w, err := fanwatch.New()
		if err != nil {
			return "", fmt.Errorf("ABA can't watch files here: %w", err)
		}
		held := w.Held()
		w.Close()
		go w.Run() // lets go of it
		detail := "fanotify: the kernel stops whoever opens a bait until ABA has looked"
		if !held {
			detail = "fanotify without permission events: readers are frozen a moment after they open a bait, not before"
		}
		if err := procinfo.FreezerStatus(); err != nil {
			detail += "; no cgroup v2 freezer, so a frozen program is only stopped"
		}
		return detail, nil
	}}}
}

// restoreSteps undo what's left in the system on uninstall: the frozen
// control group (whatever is still in it was released a step earlier) and
// ABA's folder under /run.
func restoreSteps() []Step {
	steps := []Step{{Name: "Removing the frozen group", Soft: true, Run: func() (string, error) {
		err := procinfo.RemoveFreezer()
		os.RemoveAll(paths.RunDir())
		return "", err
	}}}
	if selinux.Enabled() {
		steps = append(steps, Step{Name: "Removing the SELinux label rule", Soft: true, Run: func() (string, error) {
			return "", selinux.UnlabelProgramDir(paths.InstallDir())
		}})
	}
	return steps
}

// labelSteps give the program files the label SELinux starts an ordinary
// service from (bin_t). Without it, on Fedora, RHEL and the like, systemd
// runs the service in its own domain, which may not watch files in a home
// folder: every bait fails with "permission denied" (see package selinux).
func labelSteps() []Step {
	if !selinux.Enabled() {
		return nil
	}
	// Soft: a label that can't be set is said, and the service tries again
	// itself when it starts (and `aba doctor` shows it), so setup goes on.
	return []Step{{Name: "Labelling the program for SELinux", Soft: true, Run: func() (string, error) {
		return selinux.LabelProgramDir(paths.InstallDir())
	}}}
}

// LabelProgramFiles runs after an update put new program files in place:
// anything there without the program's SELinux label (an install from
// before ABA labelled it, or a full relabel of the system) gets it, before
// the service is started from them.
func LabelProgramFiles() (string, error) {
	if len(selinux.Mislabelled(paths.InstallDir())) == 0 {
		return "", nil
	}
	return selinux.LabelProgramDir(paths.InstallDir())
}

// The command people type is a link in /usr/local/bin, which is on
// everyone's PATH, to the installed program.
const pathLink = "/usr/local/bin/" + paths.CLIExe

func ours(dir string) bool {
	target, err := os.Readlink(pathLink)
	return err == nil && target == filepath.Join(dir, paths.CLIExe)
}

// AddToPath makes `aba` in dir something people can type in a terminal.
func AddToPath(dir string) error {
	if ours(dir) {
		return nil
	}
	if _, err := os.Lstat(pathLink); err == nil {
		return fmt.Errorf("%s already exists and isn't ABA's: run %s directly, or remove it", pathLink, filepath.Join(dir, paths.CLIExe))
	}
	if err := os.MkdirAll(filepath.Dir(pathLink), 0o755); err != nil {
		return err
	}
	return os.Symlink(filepath.Join(dir, paths.CLIExe), pathLink)
}

// RemoveFromPath undoes AddToPath.
func RemoveFromPath(dir string) error {
	if !ours(dir) {
		return nil
	}
	return os.Remove(pathLink)
}

// deleteProgramFiles removes the install folder on uninstall. A running
// program can be deleted on Linux, the one doing the uninstalling included.
func deleteProgramFiles() (string, error) {
	return "", os.RemoveAll(paths.InstallDir())
}

// scheduleDelete deletes p (see deleteProgramFiles: now always works).
func scheduleDelete(p string) { os.Remove(p) }

// permissionSteps run once the service is started: whatever the person at
// the screen has to allow for it to protect (on macOS, Full Disk Access).
// Nothing has to be allowed on Linux, but a security policy can still stop
// the service from watching (SELinux, see labelSteps): this waits for the
// service's first check and says what it found, so that setup doesn't end
// with "installed" over baits nothing watches.
func permissionSteps() []Step {
	return []Step{{Name: "Checking that the service watches the baits", Soft: true, Run: func() (string, error) {
		for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			st, err := config.LoadState()
			if err != nil {
				continue
			}
			if len(st.Baits) == 0 {
				return "no baits to watch", nil
			}
			for _, h := range st.Health {
				if h.Name == "Watching baits" {
					if h.OK {
						return h.Detail, nil
					}
					return "", errors.New(h.Detail)
				}
			}
		}
		return "the service hasn't finished its first check yet: `sudo aba doctor` shows it in a minute", nil
	}}}
}

// tidyAfterData: the data folder has nothing around it of ABA's to remove.
func tidyAfterData() {}
