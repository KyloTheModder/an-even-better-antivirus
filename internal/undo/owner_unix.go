//go:build !windows

package undo

import (
	"os"
	"syscall"
)

// sameAs gives dst (a file or folder ABA just made) src's owner and
// permissions (and on a Mac its extended attributes: Finder tags and the
// like), through the open files, never the paths.
func sameAs(dst, src *os.File, _ string) error {
	fi, err := src.Stat()
	if err != nil {
		return nil
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if err := dst.Chown(int(st.Uid), int(st.Gid)); err != nil {
			return err
		}
	}
	if err := dst.Chmod(fi.Mode().Perm()); err != nil {
		return err
	}
	copyXattrs(dst, src)
	return nil
}

func inUse(err error) bool { return false }
