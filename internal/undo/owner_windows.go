package undo

import (
	"errors"
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var privOnce sync.Once

// sameAs makes dst (a file or folder ABA just made) the person's (sid),
// not the administrator's who ran the restore; without a person, the copy's
// owner. Its permissions are what its folder passes on. Through the open
// handle, never the path.
func sameAs(dst, src *os.File, person string) error {
	privOnce.Do(func() { enablePrivilege("SeRestorePrivilege") })
	owner, err := windows.StringToSid(person)
	if err != nil {
		sd, err := windows.GetSecurityInfo(windows.Handle(src.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return nil // unknown: it stays the restorer's
		}
		if owner, _, err = sd.Owner(); err != nil || owner == nil {
			return nil
		}
	}
	h, _, e := procReOpenFile.Call(dst.Fd(), windows.WRITE_OWNER|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_FLAG_BACKUP_SEMANTICS)
	if windows.Handle(h) == windows.InvalidHandle {
		return nil
	}
	_ = e
	defer windows.CloseHandle(windows.Handle(h))
	windows.SetSecurityInfo(windows.Handle(h), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil)
	return nil
}

func enablePrivilege(name string) {
	var tok windows.Token
	if windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok) != nil {
		return
	}
	defer tok.Close()
	var luid windows.LUID
	n, _ := windows.UTF16PtrFromString(name)
	if windows.LookupPrivilegeValue(nil, n, &luid) != nil {
		return
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	windows.AdjustTokenPrivileges(tok, false, &tp, uint32(unsafe.Sizeof(tp)), nil, nil)
}

func inUse(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
}
