//go:build linux && synology && (amd64 || arm64)

package fs

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/restic/restic/internal/data"
	"github.com/restic/restic/internal/errors"
	rtest "github.com/restic/restic/internal/test"
	"golang.org/x/sys/unix"
)

// fakeSyno stands in for the DSM kernel: one archive mask per inode, the
// overwrite replaces it, like syno_archive_overwrite.
type fakeSyno struct {
	t     *testing.T
	masks map[uint64]uint32
	calls []string
	// modes holds the permission bits of the path when setxattr or overwrite ran.
	modes  []os.FileMode
	xattrs map[string][]byte
	// acls holds the value of system.syno_acl_inherit per inode, owns the
	// value of system.syno_acl_self as getxattr returns it.
	acls map[uint64][]byte
	owns map[uint64][]byte
	// projected, when set, is the mode DSM computes from the ACL of the test
	// path and reports while the path is in ACL mode, see overwrite.
	projected *os.FileMode

	lstatErr, fstatErr, overwriteErr, setxattrErr, getxattrErr, getxattrOwnErr error
}

func installFakeSyno(t *testing.T) *fakeSyno {
	t.Helper()
	f := &fakeSyno{t: t, masks: map[uint64]uint32{}, xattrs: map[string][]byte{},
		acls: map[uint64][]byte{}, owns: map[uint64][]byte{}}
	oldSys, oldState := synoSys, synoState
	synoSys = synoSyscalls{lstat: f.lstat, fstat: f.fstat, overwrite: f.overwrite, setxattr: f.setxattr, getxattr: f.getxattr}
	synoState = &synoProcessState{}
	t.Cleanup(func() { synoSys, synoState = oldSys, oldState })
	return f
}

func (f *fakeSyno) lstatInode(path string) unix.Stat_t {
	var st unix.Stat_t
	rtest.OK(f.t, unix.Lstat(path, &st))
	return st
}

func (f *fakeSyno) fstatInode(fd int) unix.Stat_t {
	var st unix.Stat_t
	rtest.OK(f.t, unix.Fstat(fd, &st))
	return st
}

func (f *fakeSyno) setMask(path string, mask uint32) {
	f.masks[f.lstatInode(path).Ino] = mask
}

func (f *fakeSyno) mask(path string) uint32 {
	return f.masks[f.lstatInode(path).Ino]
}

func (f *fakeSyno) lstat(path string) (uint32, error) {
	f.calls = append(f.calls, "lstat")
	if f.lstatErr != nil {
		return 0, f.lstatErr
	}
	return f.masks[f.lstatInode(path).Ino], nil
}

func (f *fakeSyno) fstat(fd int) (uint32, error) {
	f.calls = append(f.calls, "fstat")
	if f.fstatErr != nil {
		return 0, f.fstatErr
	}
	return f.masks[f.fstatInode(fd).Ino], nil
}

func (f *fakeSyno) overwrite(fd int, mask uint32) error {
	st := f.fstatInode(fd)
	f.calls = append(f.calls, fmt.Sprintf("overwrite %#x", mask))
	f.modes = append(f.modes, os.FileMode(st.Mode&0o7777))
	if f.overwriteErr != nil {
		return f.overwriteErr
	}
	f.masks[st.Ino] = mask
	if f.projected != nil && mask&synoACLSupport != 0 {
		// DSM reports the mode it computes from the ACL, whatever was set with
		// chmod before. The fake has no stat of its own, so it sets that mode.
		rtest.OK(f.t, unix.Fchmod(fd, uint32(*f.projected)))
	}
	return nil
}

func (f *fakeSyno) getxattr(path, name string) ([]byte, error) {
	f.calls = append(f.calls, "getxattr "+name)
	if name == synoACLXattr {
		if f.getxattrOwnErr != nil {
			return nil, f.getxattrOwnErr
		}
		own, ok := f.owns[f.lstatInode(path).Ino]
		if !ok {
			return nil, unix.ENODATA
		}
		return own, nil
	}
	if f.getxattrErr != nil {
		return nil, f.getxattrErr
	}
	return f.acls[f.lstatInode(path).Ino], nil
}

func (f *fakeSyno) setOwnACL(path string, acl string) {
	f.owns[f.lstatInode(path).Ino] = synoTestACL(f.t, acl)
}

func (f *fakeSyno) setACL(path string, mask uint32, acl string) {
	f.setMask(path, mask)
	f.acls[f.lstatInode(path).Ino] = synoTestACL(f.t, acl)
}

// aclInForce reports whether path is still as the last overwrite left it: in
// ACL mode, with the mode DSM computes from the ACL. On DSM a chmod after the
// ACL was written puts the path back in Linux mode; here it shows as a mode
// that is not the projected one.
func (f *fakeSyno) aclInForce(path string) bool {
	st := f.lstatInode(path)
	return f.masks[st.Ino]&synoACLSupport != 0 && os.FileMode(st.Mode&0o7777) == *f.projected
}

func (f *fakeSyno) setxattr(path, name string, value []byte) error {
	st := f.lstatInode(path)
	f.calls = append(f.calls, "setxattr "+name)
	f.modes = append(f.modes, os.FileMode(st.Mode&0o7777))
	if f.setxattrErr != nil {
		return f.setxattrErr
	}
	f.xattrs[path] = append([]byte(nil), value...)
	return nil
}

type warnings []string

func (w *warnings) warn(msg string) { *w = append(*w, msg) }

func (w *warnings) warnf(format string, args ...any) { *w = append(*w, fmt.Sprintf(format, args...)) }

func selectAll(string) bool { return true }

var testACL = []byte("recorded syno_acl_self")

func synoNode(t *testing.T, nodeType data.NodeType, bits string, withACL bool) *data.Node {
	t.Helper()
	node := &data.Node{
		Type:       nodeType,
		Mode:       0o640,
		UID:        uint32(os.Getuid()),
		GID:        uint32(os.Getgid()),
		ModTime:    time.Unix(1577930645, 123456789),
		AccessTime: time.Unix(1577930645, 123456789),
	}
	if nodeType == data.NodeTypeDir {
		node.Mode = os.ModeDir | 0o750
	}
	if bits != "" {
		node.GenericAttributes = map[data.GenericAttributeType]json.RawMessage{
			data.TypeSynologyArchiveBits: json.RawMessage(bits),
		}
	}
	if withACL {
		node.ExtendedAttributes = []data.ExtendedAttribute{{Name: synoACLXattr, Value: testACL}}
	}
	return node
}

func synoTestFile(t *testing.T, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	rtest.OK(t, os.WriteFile(path, []byte("content"), mode))
	rtest.OK(t, os.Chmod(path, mode))
	return path
}

func synoTestDir(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dir")
	rtest.OK(t, os.Mkdir(path, 0o700))
	return path
}

// T1: the DSM ACL is written after chmod, which would otherwise clear it.
func TestSynologyRestoreAfterChmod(t *testing.T) {
	for _, nodeType := range []data.NodeType{data.NodeTypeFile, data.NodeTypeDir} {
		t.Run(string(nodeType), func(t *testing.T) {
			fake := installFakeSyno(t)
			var path string
			if nodeType == data.NodeTypeFile {
				path = synoTestFile(t, 0o600)
			} else {
				path = synoTestDir(t)
			}
			fake.setMask(path, 0x013)
			node := synoNode(t, nodeType, "832", true)

			var w warnings
			rtest.OK(t, NodeRestoreMetadata(node, path, w.warn, selectAll, false))
			rtest.Equals(t, []string{"fstat", "setxattr " + synoACLXattr, "overwrite 0x353"}, fake.calls)
			want := node.Mode & os.ModePerm
			rtest.Equals(t, []os.FileMode{want, want}, fake.modes)
			rtest.Equals(t, uint32(0x353), fake.mask(path))
			rtest.Equals(t, 0, len(w))

			fi, err := os.Lstat(path)
			rtest.OK(t, err)
			rtest.Equals(t, node.ModTime, fi.ModTime())
		})
	}
}

// T2: the recorded ACL group replaces the current one, the other bits stay.
func TestSynologyRestoreMerge(t *testing.T) {
	for _, tc := range []struct {
		cur, want uint32
	}{
		{0x013, 0x353},
		{0x011, 0x351},
		{0x000, 0x340},
		{0x7ff, 0x75f},
	} {
		t.Run(fmt.Sprintf("%#x", tc.cur), func(t *testing.T) {
			fake := installFakeSyno(t)
			path := synoTestFile(t, 0o640)
			fake.setMask(path, tc.cur)

			var w warnings
			rtest.OK(t, nodeRestoreSynology(synoNode(t, data.NodeTypeFile, "832", true), path, w.warn, selectAll))
			rtest.Equals(t, []string{"fstat", "setxattr " + synoACLXattr, fmt.Sprintf("overwrite %#x", tc.want)}, fake.calls)
			rtest.Equals(t, tc.want, fake.mask(path))
			rtest.Equals(t, testACL, fake.xattrs[path])
			rtest.Equals(t, 0, len(w))
		})
	}
}

// T3: nothing to do without the attribute, and never on symlinks or special files.
func TestSynologyRestoreSkips(t *testing.T) {
	fake := installFakeSyno(t)
	dir := t.TempDir()

	file := synoTestFile(t, 0o640)
	rtest.OK(t, nodeRestoreSynology(synoNode(t, data.NodeTypeFile, "", true), file, nil, selectAll))

	link := filepath.Join(dir, "link")
	rtest.OK(t, os.Symlink(file, link))
	rtest.OK(t, nodeRestoreSynology(synoNode(t, data.NodeTypeSymlink, "832", true), link, nil, selectAll))

	fifo := filepath.Join(dir, "fifo")
	rtest.OK(t, unix.Mkfifo(fifo, 0o600))
	rtest.OK(t, nodeRestoreSynology(synoNode(t, data.NodeTypeFifo, "832", true), fifo, nil, selectAll))

	rtest.Equals(t, 0, len(fake.calls))
}

// T4: has_ACL is only set when system.syno_acl_self is restored too.
func TestSynologyRestoreWithoutACLXattr(t *testing.T) {
	for _, tc := range []struct {
		name    string
		withACL bool
		filter  func(string) bool
	}{
		{"excluded", true, func(name string) bool { return name != synoACLXattr }},
		{"not recorded", false, selectAll},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := installFakeSyno(t)
			path := synoTestFile(t, 0o640)
			fake.setMask(path, 0x013)

			rtest.OK(t, nodeRestoreSynology(synoNode(t, data.NodeTypeFile, "832", tc.withACL), path, nil, tc.filter))
			rtest.Equals(t, []string{"fstat", "overwrite 0x253"}, fake.calls)
		})
	}
}

// T5: a kernel without the DSM calls: nothing recorded, no backup warning, no
// further calls; a restore warns once.
func TestSynologyNotDSM(t *testing.T) {
	t.Run("backup", func(t *testing.T) {
		fake := installFakeSyno(t)
		fake.lstatErr = unix.ENOSYS
		var w warnings
		for i := 0; i < 2; i++ {
			node := synoNode(t, data.NodeTypeFile, "", false)
			rtest.OK(t, nodeFillSynology(node, synoTestFile(t, 0o640), w.warnf))
			rtest.Equals(t, 0, len(node.GenericAttributes))
		}
		rtest.Equals(t, []string{"lstat"}, fake.calls)
		rtest.Equals(t, 0, len(w))
	})
	t.Run("restore", func(t *testing.T) {
		fake := installFakeSyno(t)
		fake.fstatErr = unix.ENOSYS
		var w warnings
		for i := 0; i < 2; i++ {
			rtest.OK(t, nodeRestoreSynology(synoNode(t, data.NodeTypeFile, "832", true), synoTestFile(t, 0o640), w.warn, selectAll))
		}
		rtest.Equals(t, []string{"fstat"}, fake.calls)
		rtest.Equals(t, 1, len(w))
	})
}

// T6: a restore target without DSM ACLs (tmpfs, vfat, plain ext4) warns once.
func TestSynologyRestoreTargetUnsupported(t *testing.T) {
	fake := installFakeSyno(t)
	fake.overwriteErr = unix.EOPNOTSUPP
	var w warnings
	for i := 0; i < 2; i++ {
		path := synoTestFile(t, 0o640)
		fake.setMask(path, 0x013)
		rtest.OK(t, nodeRestoreSynology(synoNode(t, data.NodeTypeFile, "832", true), path, w.warn, selectAll))
	}
	rtest.Equals(t, 1, len(w))
}

// T7: backup records the ACL group only, and only for paths in ACL mode.
func TestSynologyFill(t *testing.T) {
	fake := installFakeSyno(t)
	file := synoTestFile(t, 0o640)
	dir := synoTestDir(t)
	linux := synoTestFile(t, 0o640)
	fake.setMask(file, 0x353)
	fake.setMask(dir, 0x253)
	fake.setMask(linux, 0x013)

	var w warnings
	for _, tc := range []struct {
		path     string
		nodeType data.NodeType
		want     string
	}{
		{file, data.NodeTypeFile, "832"},
		{dir, data.NodeTypeDir, "576"},
		{linux, data.NodeTypeFile, ""},
	} {
		node := &data.Node{Type: tc.nodeType}
		rtest.OK(t, nodeFillSynology(node, tc.path, w.warnf))
		if tc.want == "" {
			rtest.Equals(t, 0, len(node.GenericAttributes))
			continue
		}
		rtest.Equals(t, tc.want, string(node.GenericAttributes[data.TypeSynologyArchiveBits]))

		buf, err := json.Marshal(node)
		rtest.OK(t, err)
		var decoded data.Node
		rtest.OK(t, json.Unmarshal(buf, &decoded))
		rtest.Assert(t, reflect.DeepEqual(node.GenericAttributes, decoded.GenericAttributes),
			"generic attributes changed in a JSON round trip: %v -> %v", node.GenericAttributes, decoded.GenericAttributes)
	}
	rtest.Equals(t, 0, len(w))

	rtest.Equals(t, []string{
		"lstat", "getxattr " + synoACLEffectiveXattr,
		"lstat", "getxattr " + synoACLEffectiveXattr,
		"lstat",
	}, fake.calls)

	calls := len(fake.calls)
	link := filepath.Join(t.TempDir(), "link")
	rtest.OK(t, os.Symlink(file, link))
	rtest.OK(t, nodeFillSynology(&data.Node{Type: data.NodeTypeSymlink}, link, w.warnf))
	rtest.OK(t, nodeFillSynology(&data.Node{Type: data.NodeTypeFifo}, link, w.warnf))
	rtest.Equals(t, calls, len(fake.calls))

	fake.lstatErr = unix.EACCES
	node := &data.Node{Type: data.NodeTypeFile}
	rtest.OK(t, nodeFillSynology(node, file, w.warnf))
	rtest.Equals(t, 0, len(node.GenericAttributes))
	rtest.Equals(t, 1, len(w))
}

// T7b: a damaged attribute is reported and never written.
func TestSynologyRestoreInvalidAttribute(t *testing.T) {
	for _, bits := range []string{`"832"`, "-1", "320"} {
		t.Run(bits, func(t *testing.T) {
			fake := installFakeSyno(t)
			var w warnings
			rtest.OK(t, nodeRestoreSynology(synoNode(t, data.NodeTypeFile, bits, true), synoTestFile(t, 0o640), w.warn, selectAll))
			rtest.Equals(t, 0, len(fake.calls))
			rtest.Equals(t, 1, len(w))
		})
	}

	t.Run("bits outside the ACL group", func(t *testing.T) {
		fake := installFakeSyno(t)
		path := synoTestFile(t, 0o640)
		fake.setMask(path, 0x013)
		rtest.OK(t, nodeRestoreSynology(synoNode(t, data.NodeTypeFile, "2047", true), path, nil, selectAll))
		rtest.Equals(t, uint32(0x3f3), fake.mask(path))
	})

	t.Run("rejected by the kernel", func(t *testing.T) {
		fake := installFakeSyno(t)
		fake.overwriteErr = unix.EINVAL
		var w warnings
		rtest.OK(t, nodeRestoreSynology(synoNode(t, data.NodeTypeFile, "832", true), synoTestFile(t, 0o640), w.warn, selectAll))
		rtest.Equals(t, 1, len(w))
	})
}

// T7c: no overwrite when the mask is already right.
func TestSynologyRestoreUnchanged(t *testing.T) {
	fake := installFakeSyno(t)
	path := synoTestFile(t, 0o640)
	fake.setMask(path, 0x353)
	rtest.OK(t, nodeRestoreSynology(synoNode(t, data.NodeTypeFile, "832", true), path, nil, selectAll))
	rtest.Equals(t, []string{"fstat", "setxattr " + synoACLXattr}, fake.calls)
}

func TestSynologyRestoreErrors(t *testing.T) {
	t.Run("kernel error", func(t *testing.T) {
		fake := installFakeSyno(t)
		fake.overwriteErr = unix.EIO
		path := synoTestFile(t, 0o640)
		err := nodeRestoreSynology(synoNode(t, data.NodeTypeFile, "832", true), path, nil, selectAll)
		rtest.Assert(t, errors.Is(err, unix.EIO), "want EIO, got %v", err)
	})

	t.Run("not root", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can open any file")
		}
		fake := installFakeSyno(t)
		path := synoTestFile(t, 0o640)
		node := synoNode(t, data.NodeTypeFile, "832", true)
		node.Mode = 0

		err := nodeRestoreSynology(node, path, nil, selectAll)
		rtest.Assert(t, err == nil, "chmod has not run yet, got %v", err)

		rtest.OK(t, os.Chmod(path, 0))
		err = nodeRestoreSynology(node, path, nil, selectAll)
		rtest.Assert(t, errors.Is(err, os.ErrPermission), "want a permission error, got %v", err)
		// NodeRestoreMetadata drops permission errors when not running as root.
		calls := len(fake.calls)
		rtest.OK(t, NodeRestoreMetadata(node, path, nil, selectAll, false))
		rtest.Equals(t, calls, len(fake.calls))
	})
}

// The ACL of a DSM shared folder: one user denied everything, a user and a
// group allowed to read and write. Neither is the owner: stat reports 000.
const synoSharedFolderACL = "0100000005000000cf7f0000060000004aee00000000000006000000cf3700000600000049ee0000000000000a000000cf3700000600000031f2000000000000"

// T8: backup stores, for a path in ACL mode, the mode that says what its ACL
// allows: owner bits for at least one principal, group bits for the owning
// group, other bits for everyone. The mode stat reported does not count. The
// file type and the special bits stay, and a path in Linux mode keeps the
// mode it has.
func TestSynologyFillMode(t *testing.T) {
	const (
		readOnlyACL = "0100000006000000c50100000000000049ee0000000000000a000000c50100000000000031f2000000000000"
		denyOnlyACL = "0100000005000000cf7f00000000000049ee000000000000"
		// everyone may traverse, the owner has everything
		homesACL = "0100000005000000cf7f0000060000004aee000000000000120000000100000006000000ffffffff0000000022000000cf7f000006000000ffffffff00000000"
		// inherited by a file from the shared folder above
		inheritedACL = "0100000005000000cf7f0000000000004aee00000100000006000000cf3700000000000049ee0000010000000a000000cf3700000000000031f2000001000000"
		// uid 0 has everything: stat reports rwx for everybody
		rootACL = "0100000006000000cf7f0000000000000000000000000000"
	)
	for _, tc := range []struct {
		name     string
		nodeType data.NodeType
		mask     uint32
		acl      string
		gid      uint32
		mode     os.FileMode // as stat reports it
		want     os.FileMode
		getxattr bool
	}{
		{"shared folder", data.NodeTypeDir, 0x313, synoSharedFolderACL, 0, os.ModeDir, os.ModeDir | 0o700, true},
		{"inherited", data.NodeTypeFile, 0x253, inheritedACL, 0, 0, 0o700, true},
		{"read only", data.NodeTypeFile, 0x313, readOnlyACL, 0, 0, 0o500, true},
		{"deny only", data.NodeTypeFile, 0x313, denyOnlyACL, 0, 0, 0, true},
		{"no entries", data.NodeTypeDir, 0x213, "", 0, os.ModeDir, os.ModeDir, true},
		{"homes", data.NodeTypeDir, 0x313, homesACL, 0, os.ModeDir | 0o711, os.ModeDir | 0o711, true},
		{"owning group", data.NodeTypeFile, 0x253, readOnlyACL, 62001, 0o550, 0o550, true},
		{"other group", data.NodeTypeFile, 0x253, readOnlyACL, 62002, 0, 0o500, true},
		{"reported mode replaced", data.NodeTypeFile, 0x313, rootACL, 100, 0o777, 0o700, true},
		{"reported mode replaced by nothing", data.NodeTypeFile, 0x313, denyOnlyACL, 0, 0o777, 0, true},
		{"special bits kept", data.NodeTypeDir, 0x253, readOnlyACL, 0, os.ModeDir | os.ModeSetgid | os.ModeSticky, os.ModeDir | os.ModeSetgid | os.ModeSticky | 0o500, true},
		{"linux mode", data.NodeTypeFile, 0x013, synoSharedFolderACL, 0, 0, 0, false},
		{"linux mode 0640", data.NodeTypeFile, 0x013, "", 0, 0o640, 0o640, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := installFakeSyno(t)
			path := synoTestFile(t, 0o600)
			fake.setACL(path, tc.mask, tc.acl)

			var w warnings
			node := &data.Node{Type: tc.nodeType, Mode: tc.mode, GID: tc.gid}
			rtest.OK(t, nodeFillSynology(node, path, w.warnf))
			rtest.Equals(t, tc.want, node.Mode)
			rtest.Equals(t, 0, len(w))

			calls := []string{"lstat"}
			if tc.getxattr {
				calls = append(calls, "getxattr "+synoACLEffectiveXattr)
			}
			rtest.Equals(t, calls, fake.calls)
			_, recorded := node.GenericAttributes[data.TypeSynologyArchiveBits]
			rtest.Equals(t, tc.mask&synoACLBits != 0, recorded)
		})
	}

	t.Run("owner entry", func(t *testing.T) {
		// "owner: deny write", then "uid 61001: allow everything": what the
		// user gets depends on who owns the path.
		const acl = "01000000210000000200000000000000ffffffff0000000006000000070000000000000049ee000000000000"
		for uid, want := range map[uint32]os.FileMode{61001: 0o500, 61003: 0o700} {
			fake := installFakeSyno(t)
			path := synoTestFile(t, 0o600)
			fake.setACL(path, 0x313, acl)
			node := &data.Node{Type: data.NodeTypeFile, UID: uid}
			rtest.OK(t, nodeFillSynology(node, path, nil))
			rtest.Equals(t, want, node.Mode)
		}
	})

	t.Run("through ToNode", func(t *testing.T) {
		fake := installFakeSyno(t)
		path := synoTestFile(t, 0o640)
		fake.setACL(path, 0x313, synoSharedFolderACL)

		meta, err := NewLocal().OpenFile(path, O_NOFOLLOW, true)
		rtest.OK(t, err)
		var w warnings
		node, err := meta.ToNode(false, w.warnf)
		rtest.OK(t, err)
		rtest.OK(t, meta.Close())
		rtest.Equals(t, os.FileMode(0o700), node.Mode)
		rtest.Equals(t, "768", string(node.GenericAttributes[data.TypeSynologyArchiveBits]))
		rtest.Equals(t, 0, len(w))
	})
}

// T8b: when the ACL can not be read or is not understood the mode stays as
// stat reports it, the archive bits are still recorded and the backup says so:
// once per path for a read error, once per run for an unknown layout.
func TestSynologyFillModeErrors(t *testing.T) {
	fill := func(t *testing.T, fake *fakeSyno, acl string, w *warnings) {
		t.Helper()
		path := synoTestFile(t, 0o600)
		fake.setACL(path, 0x313, acl)
		node := &data.Node{Type: data.NodeTypeFile, Mode: 0o640}
		rtest.OK(t, nodeFillSynology(node, path, w.warnf))
		rtest.Equals(t, os.FileMode(0o640), node.Mode)
		rtest.Equals(t, "768", string(node.GenericAttributes[data.TypeSynologyArchiveBits]))
	}

	t.Run("getxattr", func(t *testing.T) {
		fake := installFakeSyno(t)
		fake.getxattrErr = unix.EIO
		var w warnings
		fill(t, fake, synoSharedFolderACL, &w)
		fill(t, fake, synoSharedFolderACL, &w)
		rtest.Equals(t, 2, len(w))
	})

	t.Run("unknown layout", func(t *testing.T) {
		fake := installFakeSyno(t)
		var w warnings
		fill(t, fake, "02"+synoSharedFolderACL[2:], &w)
		fill(t, fake, "02"+synoSharedFolderACL[2:], &w)
		rtest.Equals(t, 1, len(w))
	})
}

// T8c: a folder lists the entries its parent keeps to itself like the ones
// its parent hands down without propagation; the parent's own entries tell
// which. Backup builds a folder's node before its children's, so the parent's
// entries are at hand and nothing more is read. Only a folder whose parent
// was not built, the top of a backup, has them read, once.
func TestSynologyFillModeParent(t *testing.T) {
	const (
		// uid 61001 rwx without inherit mode, gid 62001 r-x and everyone --x for files and folders, all from one level up
		child = "0100000006000000070000000000000049ee0000010000000a000000050000000600000031f2000001000000120000000100000006000000ffffffff01000000"
		// the same three as the parent's own entries: the first one "this folder only", then "no propagation"
		thisFolder  = "0100000006000000070000000000000049ee0000000000000a000000050000000600000031f2000000000000120000000100000006000000ffffffff00000000"
		noPropagate = "0100000006000000070000000e00000049ee0000000000000a000000050000000600000031f2000000000000120000000100000006000000ffffffff00000000"
		otherUser   = "010000000600000007000000000000004aee000000000000"
	)
	effective := "getxattr " + synoACLEffectiveXattr
	own := "getxattr " + synoACLXattr

	setup := func(t *testing.T, parentACL string) (fake *fakeSyno, parent string, children []string) {
		t.Helper()
		fake = installFakeSyno(t)
		parent = synoTestDir(t)
		fake.setACL(parent, 0x313, parentACL)
		fake.setOwnACL(parent, parentACL)
		for _, name := range []string{"a", "b"} {
			path := filepath.Join(parent, name)
			rtest.OK(t, os.Mkdir(path, 0o700))
			fake.setACL(path, 0x253, child)
			children = append(children, path)
		}
		return fake, parent, children
	}
	fill := func(t *testing.T, path string, w *warnings) os.FileMode {
		t.Helper()
		node := &data.Node{Type: data.NodeTypeDir, Mode: os.ModeDir | 0o111}
		rtest.OK(t, nodeFillSynology(node, path, w.warnf))
		return node.Mode.Perm()
	}

	for _, tc := range []struct {
		name      string
		parentACL string
		want      os.FileMode
	}{
		{"kept by the parent", thisFolder, 0o511},
		{"handed down", noPropagate, 0o711},
	} {
		t.Run(tc.name+", parent first", func(t *testing.T) {
			fake, parent, children := setup(t, tc.parentACL)
			var w warnings
			rtest.Equals(t, os.FileMode(0o711), fill(t, parent, &w))
			for _, path := range children {
				rtest.Equals(t, tc.want, fill(t, path, &w))
			}
			rtest.Equals(t, []string{"lstat", effective, "lstat", effective, "lstat", effective}, fake.calls)
			rtest.Equals(t, 0, len(w))
		})

		t.Run(tc.name+", parent not built", func(t *testing.T) {
			fake, _, children := setup(t, tc.parentACL)
			var w warnings
			for _, path := range children {
				rtest.Equals(t, tc.want, fill(t, path, &w))
			}
			rtest.Equals(t, []string{"lstat", effective, own, "lstat", effective}, fake.calls)
			rtest.Equals(t, 0, len(w))
		})
	}

	t.Run("a file needs no parent", func(t *testing.T) {
		fake, _, children := setup(t, thisFolder)
		var w warnings
		node := &data.Node{Type: data.NodeTypeFile}
		rtest.OK(t, nodeFillSynology(node, children[0], w.warnf))
		rtest.Equals(t, os.FileMode(0o711), node.Mode)
		rtest.Equals(t, []string{"lstat", effective}, fake.calls)
	})

	t.Run("parent unreadable", func(t *testing.T) {
		fake, _, children := setup(t, thisFolder)
		fake.getxattrOwnErr = unix.EIO
		var w warnings
		for _, path := range children {
			rtest.Equals(t, os.FileMode(0o111), fill(t, path, &w))
		}
		rtest.Equals(t, 2, len(w))
	})

	t.Run("not an entry of the parent", func(t *testing.T) {
		_, _, children := setup(t, otherUser)
		var w warnings
		for _, path := range children {
			rtest.Equals(t, os.FileMode(0o111), fill(t, path, &w))
		}
		rtest.Equals(t, 1, len(w))
	})
}

// T9: the mode stored for a path in ACL mode is derived from its ACL (T8). On
// DSM the restore applies it with chmod and puts the ACL back after it, so
// the path ends up as its ACL says: in ACL mode, with the mode DSM computes
// from the ACL and not with the stored one.
func TestSynologyRestoreDerivedMode(t *testing.T) {
	for _, nodeType := range []data.NodeType{data.NodeTypeFile, data.NodeTypeDir} {
		t.Run(string(nodeType), func(t *testing.T) {
			fake := installFakeSyno(t)
			var path string
			if nodeType == data.NodeTypeFile {
				path = synoTestFile(t, 0o600)
			} else {
				path = synoTestDir(t)
				rtest.OK(t, os.Chmod(path, 0o750))
			}
			fake.setMask(path, 0x013)
			// stat said 000 at backup, and backup stored 0700.
			projected := os.FileMode(0)
			fake.projected = &projected
			node := synoNode(t, nodeType, "768", true)
			node.Mode = node.Mode&os.ModeType | 0o700

			var w warnings
			rtest.OK(t, NodeRestoreMetadata(node, path, w.warn, selectAll, false))
			rtest.Equals(t, 0, len(w))

			// chmod ran before the ACL was written: both calls saw the stored mode.
			rtest.Equals(t, []string{"fstat", "setxattr " + synoACLXattr, "overwrite 0x313"}, fake.calls)
			rtest.Equals(t, []os.FileMode{0o700, 0o700}, fake.modes)

			// Nothing changed the mode after that: the ACL is in force and decides.
			rtest.Assert(t, fake.aclInForce(path), "the ACL is not in force after the restore")
			fi, err := os.Lstat(path)
			rtest.OK(t, err)
			rtest.Equals(t, projected, fi.Mode().Perm())
			rtest.Equals(t, uint32(0x313), fake.mask(path))
			rtest.Equals(t, testACL, fake.xattrs[path])
			rtest.Equals(t, node.ModTime, fi.ModTime())
		})
	}
}
