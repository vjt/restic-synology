//go:build linux && synology && (amd64 || arm64)

package fs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pkg/xattr"
	"github.com/restic/restic/internal/data"
	rtest "github.com/restic/restic/internal/test"
	"golang.org/x/sys/unix"
)

// The tests in this file run against the DSM kernel itself, with no fake.
// They need root and a directory on a DSM volume that is theirs to write in:
//
//	GOOS=linux GOARCH=amd64 go test -c -tags synology ./internal/fs
//	RESTIC_TEST_SYNOLOGY_DIR=/volume1/scratch ./fs.test -test.run SynologyDSM -test.v
const synoDSMTestDirEnv = "RESTIC_TEST_SYNOLOGY_DIR"

func synoDSMTestDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv(synoDSMTestDirEnv)
	if dir == "" {
		t.Skipf("%v is not set: no DSM volume to test on", synoDSMTestDirEnv)
	}
	base, err := os.MkdirTemp(dir, "restic-dsm-test-")
	rtest.OK(t, err)
	t.Cleanup(func() { rtest.OK(t, os.RemoveAll(base)) })
	// Linux mode: what is created below inherits nothing.
	rtest.OK(t, os.Chmod(base, 0o755))
	return base
}

// synoDSMSetACL gives path the ACL entries and the ACL group of archive bits.
func synoDSMSetACL(t *testing.T, path string, acl []byte, bits uint32) {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	rtest.OK(t, err)
	defer func() { _ = unix.Close(fd) }()
	if acl != nil {
		rtest.OK(t, xattr.LSet(path, synoACLXattr, acl))
	}
	cur, err := synoFstat(fd)
	rtest.OK(t, err)
	rtest.OK(t, synoArchiveOverwrite(fd, cur&^synoACLBits|bits))
}

type synoDSMState struct {
	mode      os.FileMode
	bits      uint32
	own       string
	effective string
}

// synoDSMRead returns what DSM reports for path: the stat mode, the ACL group
// of the archive bits, the own and the effective ACL.
func synoDSMRead(t *testing.T, path string) synoDSMState {
	t.Helper()
	fi, err := os.Lstat(path)
	rtest.OK(t, err)
	mask, err := synoLstat(path)
	rtest.OK(t, err)
	state := synoDSMState{mode: fi.Mode().Perm(), bits: mask & synoACLBits}
	for name, value := range map[string]*string{synoACLXattr: &state.own, synoACLEffectiveXattr: &state.effective} {
		b, err := xattr.LGet(path, name)
		if err != nil {
			*value = "error: " + err.Error()
			continue
		}
		*value = string(b)
	}
	return state
}

func synoDSMNode(t *testing.T, path string) *data.Node {
	t.Helper()
	meta, err := NewLocal().OpenFile(path, O_NOFOLLOW, true)
	rtest.OK(t, err)
	node, err := meta.ToNode(false, func(format string, args ...any) { t.Errorf(format, args...) })
	rtest.OK(t, err)
	rtest.OK(t, meta.Close())
	return node
}

// D1: on DSM itself. Backup stores a usable mode for paths in ACL mode, with
// their own entries or with inherited ones only. After a chmod took the ACL
// away, the restore applies the stored mode and then the ACL, and DSM reports
// the path exactly as before: the stored mode is gone.
func TestSynologyDSMDerivedMode(t *testing.T) {
	base := synoDSMTestDir(t)
	acl := synoTestACL(t, synoSharedFolderACL)

	share := filepath.Join(base, "share")
	rtest.OK(t, os.Mkdir(share, 0o755))
	synoDSMSetACL(t, share, acl, synoACLSupport|synoACLExist)

	// Created below a folder in ACL mode: in ACL mode, inheriting, no own entries.
	inheritedFile := filepath.Join(share, "file")
	rtest.OK(t, os.WriteFile(inheritedFile, []byte("content"), 0o600))
	inheritedDir := filepath.Join(share, "dir")
	rtest.OK(t, os.Mkdir(inheritedDir, 0o700))
	// Owned by a group the ACL names.
	groupFile := filepath.Join(share, "group")
	rtest.OK(t, os.WriteFile(groupFile, []byte("content"), 0o600))
	rtest.OK(t, os.Lchown(groupFile, 0, 62001))

	ownFile := filepath.Join(base, "own")
	rtest.OK(t, os.WriteFile(ownFile, []byte("content"), 0o600))
	synoDSMSetACL(t, ownFile, acl, synoACLSupport|synoACLExist)

	// "uid 0: everything": stat reports rwx for everybody, and nobody else gets in.
	rootFile := filepath.Join(base, "root")
	rtest.OK(t, os.WriteFile(rootFile, []byte("content"), 0o600))
	rtest.OK(t, os.Lchown(rootFile, 61001, 62002))
	synoDSMSetACL(t, rootFile, synoTestACL(t, "0100000006000000cf7f0000000000000000000000000000"), synoACLSupport|synoACLExist)

	linuxFile := filepath.Join(base, "linux")
	rtest.OK(t, os.WriteFile(linuxFile, []byte("content"), 0o600))
	rtest.OK(t, os.Chmod(linuxFile, 0o640))

	for _, tc := range []struct {
		name          string
		path          string
		bits          uint32
		own           bool
		kernel, want  os.FileMode
		kernelDiffers bool
	}{
		{"inherited file", inheritedFile, synoACLSupport | 0x40, false, 0, 0o700, false},
		{"inherited dir", inheritedDir, synoACLSupport | 0x40, false, 0, 0o700, false},
		{"owning group", groupFile, synoACLSupport | 0x40, false, 0o770, 0o770, false},
		{"own entries", ownFile, synoACLSupport | synoACLExist, true, 0, 0o700, false},
		{"root entry", rootFile, synoACLSupport | synoACLExist, true, 0o777, 0o700, true},
		// Last: the chmod on the folder changes what the paths above inherit.
		{"folder", share, synoACLSupport | synoACLExist, true, 0, 0o700, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := synoDSMRead(t, tc.path)
			rtest.Equals(t, tc.kernel, before.mode)
			rtest.Equals(t, tc.bits, before.bits)
			rtest.Equals(t, tc.own, len(before.own) > 0 && before.own == before.effective)

			node := synoDSMNode(t, tc.path)
			rtest.Equals(t, tc.want, node.Mode.Perm())
			rtest.Equals(t, tc.kernelDiffers, node.Mode.Perm()&0o077 != before.mode&0o077)

			rtest.OK(t, os.Chmod(tc.path, 0o755))
			damaged := synoDSMRead(t, tc.path)
			rtest.Equals(t, os.FileMode(0o755), damaged.mode)
			rtest.Equals(t, uint32(0), damaged.bits)

			var w warnings
			rtest.OK(t, NodeRestoreMetadata(node, tc.path, w.warn, selectAll, false))
			rtest.Equals(t, 0, len(w))
			rtest.Equals(t, before, synoDSMRead(t, tc.path))
		})
	}

	t.Run("linux mode", func(t *testing.T) {
		before := synoDSMRead(t, linuxFile)
		rtest.Equals(t, os.FileMode(0o640), before.mode)
		rtest.Equals(t, uint32(0), before.bits)

		node := synoDSMNode(t, linuxFile)
		rtest.Equals(t, os.FileMode(0o640), node.Mode.Perm())
		rtest.Equals(t, 0, len(node.GenericAttributes))

		rtest.OK(t, os.Chmod(linuxFile, 0o600))
		rtest.OK(t, NodeRestoreMetadata(node, linuxFile, nil, selectAll, false))
		rtest.Equals(t, before, synoDSMRead(t, linuxFile))
	})
}

// D2: on DSM itself. A folder lists an entry its parent keeps to itself and
// one its parent hands down without propagation in the same way, and the
// kernel applies only the second. With an entry for everyone the mode stat
// reports shows which one it applied: the stored group and other bits must be
// those, whether the node of the parent was built before or not.
func TestSynologyDSMParentEntries(t *testing.T) {
	const (
		user        = "06000000070000000600000049ee000000000000" // uid 61001: rwx, files and folders
		thisFolder  = "120000000500000000000000ffffffff00000000" // everyone: r-x, this folder only
		noPropagate = "12000000050000000e000000ffffffff00000000" // everyone: r-x, files and folders, no propagation
	)
	base := synoDSMTestDir(t)
	oldState := synoState
	t.Cleanup(func() { synoState = oldState })

	type folder struct {
		path         string
		kernel, want os.FileMode
	}
	var parents, below []folder
	for name, entry := range map[string]string{"kept": thisFolder, "handed-down": noPropagate} {
		parent := filepath.Join(base, name)
		rtest.OK(t, os.Mkdir(parent, 0o755))
		synoDSMSetACL(t, parent, synoTestACL(t, "01000000"+user+entry), synoACLSupport|synoACLExist)
		rtest.OK(t, os.MkdirAll(filepath.Join(parent, "sub", "sub2"), 0o700))
		rtest.OK(t, os.WriteFile(filepath.Join(parent, "file"), []byte("content"), 0o600))

		// The entry for everyone applies to the folder itself either way, and
		// one level down only when it is handed down. A file is not a folder:
		// it gets what is for files.
		child := os.FileMode(0)
		if entry == noPropagate {
			child = 0o055
		}
		parents = append(parents, folder{parent, 0o055, 0o755})
		below = append(below,
			folder{filepath.Join(parent, "sub"), child, 0o700 | child},
			folder{filepath.Join(parent, "sub", "sub2"), 0, 0o700},
			folder{filepath.Join(parent, "file"), child, 0o700 | child},
		)
	}

	for _, parentFirst := range []bool{true, false} {
		name := "parent not built"
		if parentFirst {
			name = "parent first"
		}
		t.Run(name, func(t *testing.T) {
			synoState = &synoProcessState{}
			check := func(f folder) {
				t.Helper()
				rtest.Equals(t, f.kernel, synoDSMRead(t, f.path).mode&0o077)
				rtest.Equals(t, f.want, synoDSMNode(t, f.path).Mode.Perm())
			}
			if parentFirst {
				for _, f := range parents {
					check(f)
				}
			}
			for _, f := range below {
				check(f)
			}
		})
	}
}
