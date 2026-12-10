//go:build linux && synology && (amd64 || arm64)

package fs

// Synology DSM keeps a per-inode bitmask, the archive bits, next to the stat
// data. Its ACL group says whether a path is in ACL mode and whether the ACL
// stored in the system.syno_acl_self xattr applies. A chmod clears the whole
// ACL group and deletes system.syno_acl_self, so a restore, which ends with a
// chmod, leaves every path in Linux mode. This file records the ACL group at
// backup and puts the ACL back after the chmod at restore.
//
// Synology does not document this interface. The calls, the struct layout and
// the bit values below come from Synology's GPL kernel source
// (include/uapi/linux/stat.h, fs/stat.c, fs/fcntl.c) and were measured on a
// DSM 7.2 x86_64 kernel. The arm64 values come from the same source and have
// not been run on hardware.

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/restic/restic/internal/data"
	"github.com/restic/restic/internal/debug"
	"github.com/restic/restic/internal/errors"
	"golang.org/x/sys/unix"
)

const (
	// DSM system calls, same numbers on x86_64 and arm64.
	sysSynoFstat            = 820 // syno_fstat(fd, flags, *synoStat)
	sysSynoLstat            = 821 // syno_lstat(path, flags, *synoStat), does not follow symlinks
	sysSynoArchiveOverwrite = 827 // syno_archive_overwrite(fd, mask), replaces the whole mask

	// synoStatArchiveBit asks syno_*stat for the archive bits only.
	synoStatArchiveBit = 0x2

	// synoACLBits is the ACL group of the archive bits (ALL_SYNO_ACL_ARCHIVE):
	// is_read_only 0x20, is_inherit 0x40, is_owner_group 0x80, has_ACL 0x100,
	// is_support_ACL 0x200. A chmod clears exactly these bits.
	synoACLBits = 0x3e0
	// synoACLSupport (is_support_ACL) puts a path in ACL mode. The kernel
	// rejects any other ACL bit without it.
	synoACLSupport = 0x200
	// synoACLExist (has_ACL) makes the kernel apply system.syno_acl_self.
	synoACLExist = 0x100

	synoACLXattr = "system.syno_acl_self"
)

// synoStat is the kernel's struct SYNOSTAT: struct stat, then SYNOSTAT_EXTRA.
type synoStat struct {
	unix.Stat_t
	CreateTime     unix.Timespec
	ArchiveVersion uint32
	ArchiveBit     uint32
	Compressed     uint32
	Flags          uint32
	Reserved       [7]uint32
}

// synoSyscalls holds the DSM calls, so that tests can replace them.
type synoSyscalls struct {
	lstat     func(path string) (uint32, error)
	fstat     func(fd int) (uint32, error)
	overwrite func(fd int, mask uint32) error
	setxattr  func(path, name string, value []byte) error
}

var synoSys = synoSyscalls{
	lstat:     synoLstat,
	fstat:     synoFstat,
	overwrite: synoArchiveOverwrite,
	setxattr:  setxattr,
}

func synoLstat(path string) (uint32, error) {
	p, err := unix.BytePtrFromString(path)
	if err != nil {
		return 0, err
	}
	var st synoStat
	_, _, errno := unix.Syscall(sysSynoLstat, uintptr(unsafe.Pointer(p)), synoStatArchiveBit, uintptr(unsafe.Pointer(&st)))
	if errno != 0 {
		return 0, errno
	}
	return st.ArchiveBit, nil
}

func synoFstat(fd int) (uint32, error) {
	var st synoStat
	_, _, errno := unix.Syscall(sysSynoFstat, uintptr(fd), synoStatArchiveBit, uintptr(unsafe.Pointer(&st)))
	if errno != 0 {
		return 0, errno
	}
	return st.ArchiveBit, nil
}

func synoArchiveOverwrite(fd int, mask uint32) error {
	_, _, errno := unix.Syscall(sysSynoArchiveOverwrite, uintptr(fd), uintptr(mask), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// synoProcessState is shared by all backup and restore workers of a process.
type synoProcessState struct {
	// unavailable is set once a DSM call returned ENOSYS: not a DSM kernel.
	unavailable   atomic.Bool
	warnNoKernel  sync.Once
	warnNoSupport sync.Once
}

var synoState = &synoProcessState{}

func synoHasACL(nodeType data.NodeType) bool {
	// Symlinks and special files never carry ACL bits.
	return nodeType == data.NodeTypeFile || nodeType == data.NodeTypeDir
}

// nodeFillSynology records the ACL group of the DSM archive bits of path in
// the node. Paths in Linux mode get no attribute.
func nodeFillSynology(node *data.Node, path string, warnf func(format string, args ...any)) error {
	state := synoState
	if !synoHasACL(node.Type) || state.unavailable.Load() {
		return nil
	}

	mask, err := synoSys.lstat(path)
	switch {
	case errors.Is(err, unix.ENOSYS):
		// Nothing to record on a kernel without DSM ACLs: not an error.
		state.unavailable.Store(true)
		debug.Log("syno_lstat %v: %v, not a DSM kernel, DSM archive bits are not recorded", path, err)
		return nil
	case errors.Is(err, unix.EOPNOTSUPP):
		return nil
	case err != nil:
		warnf("can not obtain DSM archive bits for %v: %v", path, err)
		return nil
	}

	bits := mask & synoACLBits
	if bits == 0 {
		return nil
	}
	value, err := json.Marshal(bits)
	if err != nil {
		return errors.WithStack(err)
	}
	if node.GenericAttributes == nil {
		node.GenericAttributes = make(map[data.GenericAttributeType]json.RawMessage)
	}
	node.GenericAttributes[data.TypeSynologyArchiveBits] = value
	return nil
}

// nodeRestoreSynology puts back the DSM ACL recorded in the node. It must run
// after chmod, which clears it.
func nodeRestoreSynology(node *data.Node, path string, warn func(msg string), xattrSelectFilter func(xattrName string) bool) error {
	raw, ok := node.GenericAttributes[data.TypeSynologyArchiveBits]
	state := synoState
	if !ok || !synoHasACL(node.Type) || state.unavailable.Load() {
		return nil
	}
	warnMsg := func(msg string) {
		if warn != nil {
			warn(msg)
		}
	}

	var bits uint32
	if err := json.Unmarshal(raw, &bits); err != nil {
		warnMsg(fmt.Sprintf("DSM ACL of %v not restored: invalid %v %q", path, data.TypeSynologyArchiveBits, raw))
		return nil
	}
	bits &= synoACLBits
	if bits == 0 {
		return nil
	}
	if bits&synoACLSupport == 0 {
		warnMsg(fmt.Sprintf("DSM ACL of %v not restored: invalid %v %#x", path, data.TypeSynologyArchiveBits, bits))
		return nil
	}

	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = unix.Close(fd) }()

	cur, err := synoSys.fstat(fd)
	if err != nil {
		return state.restoreError("syno_fstat", path, err, warnMsg)
	}

	var acl []byte
	for _, attr := range node.ExtendedAttributes {
		if attr.Name == synoACLXattr {
			acl = attr.Value
			break
		}
	}
	if acl != nil && xattrSelectFilter(synoACLXattr) {
		if err := synoSys.setxattr(path, synoACLXattr, acl); err != nil {
			return err
		}
	} else {
		// has_ACL without system.syno_acl_self is accepted but has no effect.
		bits &^= synoACLExist
	}

	// The overwrite replaces the whole mask: keep the bits outside the ACL group.
	want := (cur &^ synoACLBits) | bits
	if want == cur {
		return nil
	}
	if err := synoSys.overwrite(fd, want); err != nil {
		if errors.Is(err, unix.EINVAL) {
			warnMsg(fmt.Sprintf("DSM ACL of %v not restored: archive bits %#x rejected by the kernel", path, want))
			return nil
		}
		return state.restoreError("syno_archive_overwrite", path, err, warnMsg)
	}
	return nil
}

func (s *synoProcessState) restoreError(op, path string, err error, warn func(msg string)) error {
	switch {
	case errors.Is(err, unix.ENOSYS):
		s.unavailable.Store(true)
		s.warnNoKernel.Do(func() {
			warn("not a Synology DSM kernel: DSM ACLs recorded in the snapshot are not restored")
		})
		return nil
	case errors.Is(err, unix.EOPNOTSUPP):
		s.warnNoSupport.Do(func() {
			warn(fmt.Sprintf("restore target does not support DSM ACLs (first at %v): paths are restored in Linux mode", path))
		})
		return nil
	}
	return &os.PathError{Op: op, Path: path, Err: err}
}
