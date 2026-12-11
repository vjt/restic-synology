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

	ownFile := filepath.Join(base, "own")
	rtest.OK(t, os.WriteFile(ownFile, []byte("content"), 0o600))
	synoDSMSetACL(t, ownFile, acl, synoACLSupport|synoACLExist)

	linuxFile := filepath.Join(base, "linux")
	rtest.OK(t, os.WriteFile(linuxFile, []byte("content"), 0o600))
	rtest.OK(t, os.Chmod(linuxFile, 0o640))

	for _, tc := range []struct {
		name string
		path string
		bits uint32
		own  bool
	}{
		{"inherited file", inheritedFile, synoACLSupport | 0x40, false},
		{"inherited dir", inheritedDir, synoACLSupport | 0x40, false},
		{"own entries", ownFile, synoACLSupport | synoACLExist, true},
		// Last: the chmod on the folder changes what the paths above inherit.
		{"folder", share, synoACLSupport | synoACLExist, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := synoDSMRead(t, tc.path)
			rtest.Equals(t, os.FileMode(0), before.mode)
			rtest.Equals(t, tc.bits, before.bits)
			rtest.Equals(t, tc.own, before.own == string(acl))
			rtest.Assert(t, len(before.effective) == len(acl), "effective ACL: %q", before.effective)

			node := synoDSMNode(t, tc.path)
			rtest.Equals(t, os.FileMode(0o700), node.Mode.Perm())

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
