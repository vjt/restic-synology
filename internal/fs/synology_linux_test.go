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

	lstatErr, fstatErr, overwriteErr, setxattrErr error
}

func installFakeSyno(t *testing.T) *fakeSyno {
	t.Helper()
	f := &fakeSyno{t: t, masks: map[uint64]uint32{}, xattrs: map[string][]byte{}}
	oldSys, oldState := synoSys, synoState
	synoSys = synoSyscalls{lstat: f.lstat, fstat: f.fstat, overwrite: f.overwrite, setxattr: f.setxattr}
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
	return nil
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
