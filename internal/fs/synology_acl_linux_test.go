//go:build linux && synology && (amd64 || arm64)

package fs

import (
	"encoding/hex"
	"os"
	"testing"

	"github.com/restic/restic/internal/errors"
	rtest "github.com/restic/restic/internal/test"
)

func synoTestACL(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	rtest.OK(t, err)
	return b
}

func synoRWX(bits uint32) string {
	s := []byte("---")
	for i, c := range []byte("rwx") {
		if bits&(4>>i) != 0 {
			s[i] = c
		}
	}
	return string(s)
}

// The principals of the measurements: uid 61001, uid 61002, a uid that no
// entry names, and a member of gid 62001 that no user entry names.
var synoTestPrincipals = map[string]synoPrincipal{
	"user1":  {synoACEUser, 61001},
	"user2":  {synoACEUser, 61002},
	"nobody": {synoACEUser, 61003},
	"group1": {synoACEGroup, 62001},
}

// synoKernelVector is one path measured on DSM 7.2 (kernel 3.10.108, x86_64):
// acl is its system.syno_acl_inherit, parent the system.syno_acl_self of its
// parent folder where the evaluation needs it, kernelMode the mode stat
// reported, and want what the kernel allowed to each principal: the path was
// opened for reading and for writing and checked with access(X_OK) by a
// process running as that uid or with that supplementary group. mode is the
// mode to store. Its group and other bits are the kernel's, unless
// kernelDiffers: the kernel's own do not say what it allows.
type synoKernelVector struct {
	name          string
	dir           bool
	uid, gid      uint32
	kernelMode    os.FileMode
	mode          os.FileMode
	kernelDiffers bool
	acl           string
	parent        string
	want          map[string]string
}

func (v synoKernelVector) applicable(t *testing.T) []synoACE {
	t.Helper()
	acl, err := parseSynoACL(synoTestACL(t, v.acl))
	rtest.OK(t, err)
	acl, err = synoACLApplicable(acl, v.dir, v.uid, func() ([]synoACE, error) {
		rtest.Assert(t, v.parent != "", "the entries of the parent folder are needed")
		return parseSynoACL(synoTestACL(t, v.parent))
	})
	rtest.OK(t, err)
	return acl
}

var synoKernelVectors = []synoKernelVector{
	{name: "exec bit", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o100,
		acl:  "0100000006000000010000000000000049ee000000000000",
		want: map[string]string{"nobody": "---", "user1": "--x"}},
	{name: "write bit", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o200,
		acl:  "0100000006000000020000000000000049ee000000000000",
		want: map[string]string{"nobody": "---", "user1": "-w-"}},
	{name: "read bit", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o400,
		acl:  "0100000006000000040000000000000049ee000000000000",
		want: map[string]string{"nobody": "---", "user1": "r--"}},
	// deny one user everything, allow a user and a group read and write: the shape of a DSM shared folder
	{name: "shared folder", dir: true, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o700,
		acl:  "0100000005000000cf7f0000060000004aee00000000000006000000cf3700000600000049ee0000000000000a000000cf3700000600000031f2000000000000",
		want: map[string]string{"group1": "rwx", "nobody": "---", "user1": "rwx", "user2": "---"}},
	{name: "read only", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o500,
		acl:  "0100000006000000c50100000000000049ee0000000000000a000000c50100000000000031f2000000000000",
		want: map[string]string{"group1": "r-x", "nobody": "---", "user1": "r-x", "user2": "---"}},
	{name: "user and group add up", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o600,
		acl:  "0100000006000000040000000000000049ee0000000000000a000000020000000000000031f2000000000000",
		want: map[string]string{"group1": "-w-", "nobody": "---", "user1": "r--", "user2": "---"}},
	// the first entry that names a bit decides
	{name: "allow before deny", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o700,
		acl:  "0100000006000000070000000000000049ee00000000000005000000020000000000000049ee000000000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "rwx", "user2": "---"}},
	{name: "deny before allow", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o500,
		acl:  "0100000005000000020000000000000049ee00000000000006000000070000000000000049ee000000000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "r-x", "user2": "---"}},
	{name: "allow, deny, allow", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o400,
		acl:  "0100000006000000040000000000000049ee00000000000005000000020000000000000049ee00000000000006000000020000000000000049ee000000000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "r--", "user2": "---"}},
	{name: "deny everyone first", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o500,
		acl:  "01000000110000000200000000000000ffffffff0000000006000000070000000000000049ee000000000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "r-x", "user2": "---"}},
	{name: "deny authenticated users first", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o500,
		acl:  "01000000410000000200000000000000ffffffff0000000006000000070000000000000049ee000000000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "r-x", "user2": "---"}},
	// only members of the group lose the bit
	{name: "deny a group first", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o700,
		acl:  "0100000009000000020000000000000031f200000000000006000000070000000000000049ee000000000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "rwx", "user2": "---"}},
	// the user is the owner
	{name: "deny the owner first", dir: false, uid: 61001, gid: 63000, kernelMode: 0o500, mode: 0o500,
		acl:  "01000000210000000200000000000000ffffffff0000000006000000070000000000000049ee000000000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "r-x", "user2": "---"}},
	{name: "deny the owner first, other owner", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o700,
		acl:  "01000000210000000200000000000000ffffffff0000000006000000070000000000000049ee000000000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "rwx", "user2": "---"}},
	{name: "deny a user before everyone", dir: false, uid: 0, gid: 0, kernelMode: 0o444, mode: 0o444,
		acl:  "0100000005000000040000000000000049ee000000000000120000000400000000000000ffffffff00000000",
		want: map[string]string{"group1": "r--", "nobody": "r--", "user1": "---", "user2": "r--"}},
	{name: "everyone before deny a user", dir: false, uid: 0, gid: 0, kernelMode: 0o444, mode: 0o444,
		acl:  "01000000120000000400000000000000ffffffff0000000005000000040000000000000049ee000000000000",
		want: map[string]string{"group1": "r--", "nobody": "r--", "user1": "r--", "user2": "r--"}},
	{name: "owner entry, owned by the user", dir: false, uid: 61001, gid: 63000, kernelMode: 0o700, mode: 0o700,
		acl:  "0100000022000000cf7f000000000000ffffffff00000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "rwx", "user2": "---"}},
	{name: "owner entry, owned by root", dir: false, uid: 0, gid: 0, kernelMode: 0o700, mode: 0o700,
		acl:  "0100000022000000cf7f000000000000ffffffff00000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "---", "user2": "---"}},
	{name: "group entry for the owning group", dir: false, uid: 61003, gid: 62001, kernelMode: 0o550, mode: 0o550,
		acl:  "010000000a000000c50100000000000031f2000000000000",
		want: map[string]string{"group1": "r-x", "nobody": "---", "user1": "---"}},
	// applies to every uid; the kernel leaves it out of the mode it reports
	{name: "authenticated users", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o555, kernelDiffers: true,
		acl:  "0100000042000000c501000000000000ffffffff00000000",
		want: map[string]string{"group1": "r-x", "nobody": "r-x", "user1": "r-x", "user2": "r-x"}},
	// applies to no ordinary uid; the kernel reports it for owner and group
	{name: "system", dir: false, uid: 61001, gid: 63000, kernelMode: 0o550, mode: 0o500, kernelDiffers: true,
		acl:  "0100000082000000c501000000000000ffffffff00000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "---", "user2": "---"}},
	// the kernel reports an entry for uid 0 as rwx for everybody
	{name: "root user", dir: false, uid: 61001, gid: 63000, kernelMode: 0o777, mode: 0o700, kernelDiffers: true,
		acl:  "0100000006000000cf7f0000000000000000000000000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "---", "user2": "---"}},
	// and one for gid 0 the same way
	{name: "root group", dir: false, uid: 61001, gid: 63000, kernelMode: 0o555, mode: 0o500, kernelDiffers: true,
		acl:  "010000000a000000c5010000000000000000000000000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "---", "user2": "---"}},
	{name: "below a folder in Linux mode owned by root", dir: false, uid: 61001, gid: 63000, kernelMode: 0o777, mode: 0o755, kernelDiffers: true,
		acl:  "0100000006000000cf2700000000000000000000000000000a000000c501000000000000000000000000000012000000c501000000000000ffffffff00000000",
		want: map[string]string{"group1": "r-x", "nobody": "r-x", "user1": "r-x", "user2": "r-x"}},
	// entries made up by the kernel from the mode of the parent
	{name: "below a folder in Linux mode", dir: false, uid: 61001, gid: 63000, kernelMode: 0o000, mode: 0o700,
		acl:  "0100000006000000cf270000000000004aee0000010000000a000000c50100000000000031f2000001000000",
		want: map[string]string{"group1": "r-x", "nobody": "---", "user1": "---", "user2": "rwx"}},
	{name: "deny only", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o000,
		acl:  "0100000005000000cf7f00000000000049ee000000000000",
		want: map[string]string{"group1": "---", "nobody": "---", "user1": "---", "user2": "---"}},
	// own entries come first
	{name: "inherited deny, own allow", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o700,
		acl:  "0100000006000000070000000000000049ee00000000000005000000020000000000000049ee00000100000006000000050000000000000049ee000001000000",
		want: map[string]string{"nobody": "---", "user1": "rwx"}},
	{name: "inherited allow, own deny", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o500,
		acl:  "0100000005000000020000000000000049ee00000000000006000000070000000000000049ee000001000000",
		want: map[string]string{"nobody": "---", "user1": "r-x"}},
	{name: "three levels", dir: false, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o700,
		acl:  "0100000009000000040000000000000031f200000000000006000000020000000000000049ee00000000000005000000020000000000000049ee00000200000006000000070000000000000049ee0000020000000a000000050000000000000031f2000002000000",
		want: map[string]string{"group1": "--x", "nobody": "---", "user1": "rwx"}},
	// an inherit-only entry does not apply to the folder itself
	{name: "inherit only", dir: true, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o100,
		acl:  "0100000006000000070000000700000049ee00000000000006000000010000000000000049ee000000000000",
		want: map[string]string{"nobody": "---", "user1": "--x"}},
	// without inherit-only the entry applies to the folder too
	{name: "files only", dir: true, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o700,
		acl:  "0100000006000000070000000200000049ee00000000000006000000010000000000000049ee000000000000",
		want: map[string]string{"nobody": "---", "user1": "rwx"}},
	// the kernel adds a user entry for the owner after the inherit-only owner entry
	{name: "inherited owner entry", dir: true, uid: 0, gid: 0, kernelMode: 0o711, mode: 0o711,
		acl:    "0100000022000000cf7f000007000000ffffffff0100000006000000cf7f000000000000000000000100000006000000050000000600000049ee000001000000120000000100000006000000ffffffff01000000",
		parent: "",
		want:   map[string]string{"group1": "--x", "nobody": "--x", "user1": "r-x"}},
	// listed for the child folder, not applied: the parent keeps the entry to itself
	{name: "this folder only, child folder", dir: true, uid: 0, gid: 0, kernelMode: 0o111, mode: 0o511,
		acl:    "0100000006000000070000000000000049ee0000010000000a000000050000000600000031f2000001000000120000000100000006000000ffffffff01000000",
		parent: "0100000006000000070000000000000049ee0000000000000a000000050000000600000031f2000000000000120000000100000006000000ffffffff00000000",
		want:   map[string]string{"group1": "r-x", "nobody": "--x", "user1": "--x"}},
	{name: "this folder only, two folders below", dir: true, uid: 0, gid: 0, kernelMode: 0o111, mode: 0o511,
		acl:  "0100000006000000070000000000000049ee0000020000000a000000050000000600000031f2000002000000120000000100000006000000ffffffff02000000",
		want: map[string]string{"group1": "r-x", "nobody": "--x", "user1": "--x"}},
	// not listed for a file
	{name: "this folder only, child file", dir: false, uid: 0, gid: 0, kernelMode: 0o111, mode: 0o511,
		acl:  "010000000a000000050000000000000031f2000001000000120000000100000000000000ffffffff01000000",
		want: map[string]string{"group1": "r-x", "nobody": "--x", "user1": "--x"}},
	// the same bytes as two cases above, and applied: the parent hands the entry one level down
	{name: "no propagation, child folder", dir: true, uid: 0, gid: 0, kernelMode: 0o111, mode: 0o711,
		acl:    "0100000006000000070000000000000049ee0000010000000a000000050000000600000031f2000001000000120000000100000006000000ffffffff01000000",
		parent: "0100000006000000070000000e00000049ee0000000000000a000000050000000600000031f2000000000000120000000100000006000000ffffffff00000000",
		want:   map[string]string{"group1": "r-x", "nobody": "--x", "user1": "rwx"}},
	{name: "no propagation, two folders below", dir: true, uid: 0, gid: 0, kernelMode: 0o111, mode: 0o511,
		acl:  "010000000a000000050000000600000031f2000002000000120000000100000006000000ffffffff02000000",
		want: map[string]string{"group1": "r-x", "nobody": "--x", "user1": "--x"}},
	{name: "inherit only without propagation, child folder", dir: true, uid: 0, gid: 0, kernelMode: 0o111, mode: 0o711,
		acl:    "0100000006000000070000000000000049ee0000010000000a000000050000000600000031f2000001000000120000000100000006000000ffffffff01000000",
		parent: "0100000006000000070000000f00000049ee0000000000000a000000050000000600000031f2000000000000120000000100000006000000ffffffff00000000",
		want:   map[string]string{"group1": "r-x", "nobody": "--x", "user1": "rwx"}},
	{name: "no propagation to files, child folder", dir: true, uid: 0, gid: 0, kernelMode: 0o111, mode: 0o511,
		acl:  "010000000a000000050000000600000031f2000001000000120000000100000006000000ffffffff01000000",
		want: map[string]string{"group1": "r-x", "nobody": "--x", "user1": "--x"}},
	{name: "no propagation to files, child file", dir: false, uid: 0, gid: 0, kernelMode: 0o111, mode: 0o711,
		acl:  "0100000006000000070000000000000049ee0000010000000a000000050000000000000031f2000001000000120000000100000000000000ffffffff01000000",
		want: map[string]string{"group1": "r-x", "nobody": "--x", "user1": "rwx"}},
	{name: "this folder only deny, child folder", dir: true, uid: 0, gid: 0, kernelMode: 0o111, mode: 0o711,
		acl:    "0100000005000000040000000000000049ee00000100000006000000070000000600000049ee000001000000120000000100000006000000ffffffff01000000",
		parent: "0100000005000000040000000000000049ee00000000000006000000070000000600000049ee000000000000120000000100000006000000ffffffff00000000",
		want:   map[string]string{"group1": "--x", "nobody": "--x", "user1": "rwx"}},
	{name: "no propagation deny, child folder", dir: true, uid: 0, gid: 0, kernelMode: 0o111, mode: 0o311,
		acl:    "0100000005000000040000000000000049ee00000100000006000000070000000600000049ee000001000000120000000100000006000000ffffffff01000000",
		parent: "0100000005000000040000000e00000049ee00000000000006000000070000000600000049ee000000000000120000000100000006000000ffffffff00000000",
		want:   map[string]string{"group1": "--x", "nobody": "--x", "user1": "-wx"}},
	{name: "this folder only next to no propagation", dir: true, uid: 0, gid: 0, kernelMode: 0o111, mode: 0o311,
		acl:    "0100000006000000050000000000000049ee00000100000006000000020000000000000049ee000001000000120000000100000006000000ffffffff01000000",
		parent: "0100000006000000050000000000000049ee00000000000006000000020000000e00000049ee000000000000120000000100000006000000ffffffff00000000",
		want:   map[string]string{"group1": "--x", "nobody": "--x", "user1": "-wx"}},
	{name: "this folder only for everyone", dir: true, uid: 0, gid: 0, kernelMode: 0o000, mode: 0o700,
		acl:    "0100000006000000070000000600000049ee000001000000120000000500000000000000ffffffff01000000",
		parent: "0100000006000000070000000600000049ee000000000000120000000500000000000000ffffffff00000000",
		want:   map[string]string{"group1": "---", "nobody": "---", "user1": "rwx"}},
	{name: "no propagation for everyone", dir: true, uid: 0, gid: 0, kernelMode: 0o555, mode: 0o755,
		acl:    "0100000006000000070000000600000049ee000001000000120000000500000000000000ffffffff01000000",
		parent: "0100000006000000070000000600000049ee00000000000012000000050000000e000000ffffffff00000000",
		want:   map[string]string{"group1": "r-x", "nobody": "r-x", "user1": "rwx"}},
	{name: "owner entry and this folder only deny", dir: true, uid: 61001, gid: 63000, kernelMode: 0o711, mode: 0o711,
		acl:    "01000000220000000700000007000000ffffffff0100000006000000070000000000000049ee00000100000005000000020000000000000049ee000001000000120000000100000006000000ffffffff01000000",
		parent: "01000000220000000700000006000000ffffffff0000000005000000020000000000000049ee000000000000120000000100000006000000ffffffff00000000",
		want:   map[string]string{"group1": "--x", "nobody": "--x", "user1": "rwx"}},
	{name: "owner entry without propagation", dir: true, uid: 61001, gid: 63000, kernelMode: 0o711, mode: 0o711,
		acl:    "01000000220000000700000001000000ffffffff0100000006000000070000000000000049ee00000100000006000000010000000600000049ee000001000000120000000100000006000000ffffffff01000000",
		parent: "0100000022000000070000000e000000ffffffff0000000006000000010000000600000049ee000000000000120000000100000006000000ffffffff00000000",
		want:   map[string]string{"group1": "--x", "nobody": "--x", "user1": "rwx"}},
	{name: "this folder only for the owning group", dir: true, uid: 61003, gid: 62001, kernelMode: 0o111, mode: 0o711,
		acl:    "010000000a000000050000000000000031f200000100000006000000070000000600000049ee000001000000120000000100000006000000ffffffff01000000",
		parent: "010000000a000000050000000000000031f200000000000006000000070000000600000049ee000000000000120000000100000006000000ffffffff00000000",
		want:   map[string]string{"group1": "--x", "nobody": "--x", "user1": "rwx"}},
}

// A1: the evaluation gives every principal what the DSM kernel gave it.
func TestSynologyACLAccess(t *testing.T) {
	for _, tc := range synoKernelVectors {
		t.Run(tc.name, func(t *testing.T) {
			acl := tc.applicable(t)
			for name, want := range tc.want {
				got := synoRWX(synoACLAccess(acl, tc.uid, synoTestPrincipals[name]))
				rtest.Assert(t, got == want, "%v: got %v, the kernel allowed %v", name, got, want)
			}
		})
	}
}

// A2: the mode. No principal has a bit the owner bits lack; the group and
// other bits are the ones the kernel reported, where the kernel's are right.
func TestSynologyACLMode(t *testing.T) {
	for _, tc := range synoKernelVectors {
		t.Run(tc.name, func(t *testing.T) {
			got := synoACLMode(tc.applicable(t), tc.uid, tc.gid)
			rtest.Equals(t, tc.mode, got)
			rtest.Equals(t, tc.kernelDiffers, got&0o077 != tc.kernelMode&0o077)
			for name, allowed := range tc.want {
				for i, c := range []byte(allowed) {
					rtest.Assert(t, c == '-' || got&(0o400>>i) != 0, "%v has %v, the mode is %04o", name, allowed, got)
				}
			}
		})
	}

	t.Run("no entries", func(t *testing.T) {
		acl, err := parseSynoACL(nil)
		rtest.OK(t, err)
		acl, err = synoACLApplicable(acl, true, 0, nil)
		rtest.OK(t, err)
		rtest.Equals(t, os.FileMode(0), synoACLMode(acl, 0, 0))
	})
}

// A3: a folder lists an entry its parent keeps to itself and one its parent
// hands down without propagation with the same bytes. The entries of the
// parent itself decide, and they are asked for only then.
func TestSynologyACLParentEntries(t *testing.T) {
	const (
		// uid 61001 rwx without inherit mode, gid 62001 r-x and everyone --x for files and folders, all from one level up
		child = "0100000006000000070000000000000049ee0000010000000a000000050000000600000031f2000001000000120000000100000006000000ffffffff01000000"
		// the same three as the parent's own entries: the first one "this folder only", then "no propagation"
		thisFolder  = "0100000006000000070000000000000049ee0000000000000a000000050000000600000031f2000000000000120000000100000006000000ffffffff00000000"
		noPropagate = "0100000006000000070000000e00000049ee0000000000000a000000050000000600000031f2000000000000120000000100000006000000ffffffff00000000"
	)
	user1 := synoTestPrincipals["user1"]
	parse := func(s string) []synoACE {
		acl, err := parseSynoACL(synoTestACL(t, s))
		rtest.OK(t, err)
		return acl
	}
	parent := func(s string, calls *int) func() ([]synoACE, error) {
		return func() ([]synoACE, error) {
			*calls++
			return parse(s), nil
		}
	}

	for _, tc := range []struct {
		name   string
		acl    string
		dir    bool
		parent string
		want   string
		calls  int
	}{
		{"kept by the parent", child, true, thisFolder, "--x", 1},
		{"handed down", child, true, noPropagate, "rwx", 1},
		// What a file lists applies to it.
		{"file", child, false, thisFolder, "rwx", 0},
		// Two levels up: an entry without propagation never gets that far.
		{"grandparent", child[:len(child)-8*3-32*2] + "02" + child[len(child)-8*3-32*2+2:], true, noPropagate, "--x", 0},
		// Every inherited entry has an inherit mode: nothing to ask.
		{"inherit modes", "0100000006000000070000000600000049ee000001000000", true, thisFolder, "rwx", 0},
		// The folder's own entries apply as they are.
		{"own entry", thisFolder, true, noPropagate, "rwx", 0},
		// After an inherit-only owner entry comes a user entry for the owner of the
		// path, uid 0 here. One for another uid is an entry like any other.
		{"another user after an owner entry", "01000000" + "2200000007000000" + "07000000ffffffff01000000" + child[8:48], true, thisFolder, "---", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			acl, err := synoACLApplicable(parse(tc.acl), tc.dir, 0, parent(tc.parent, &calls))
			rtest.OK(t, err)
			rtest.Equals(t, tc.want, synoRWX(synoACLAccess(acl, 0, user1)))
			rtest.Equals(t, tc.calls, calls)
		})
	}

	t.Run("parent unreadable", func(t *testing.T) {
		failed := errors.New("failed")
		_, err := synoACLApplicable(parse(child), true, 0, func() ([]synoACE, error) { return nil, failed })
		rtest.Assert(t, errors.Is(err, failed), "got %v", err)
	})

	t.Run("not an entry of the parent", func(t *testing.T) {
		calls := 0
		// The parent's own entries are for another uid.
		_, err := synoACLApplicable(parse(child), true, 0, parent("010000000600000007000000000000004aee000000000000", &calls))
		rtest.Assert(t, err != nil, "no error")
	})
}

// A4: anything that is not the layout measured on DSM is refused.
func TestSynologyACLParse(t *testing.T) {
	const entry = "06000000cf3700000600000049ee000002000000"

	acl, err := parseSynoACL(synoTestACL(t, "01000000"+entry+"110000000200000000000000ffffffff00000000"))
	rtest.OK(t, err)
	rtest.Equals(t, []synoACE{
		{allow: true, kind: synoACEUser, perm: 0x37cf, inherit: 0x6, id: 61001, level: 2},
		{allow: false, kind: synoACEEveryone, perm: 0x2, inherit: 0, id: 0xffffffff, level: 0},
	}, acl)

	acl, err = parseSynoACL(synoTestACL(t, "01000000"))
	rtest.OK(t, err)
	rtest.Equals(t, 0, len(acl))

	for name, value := range map[string]string{
		"truncated header":       "0100",
		"truncated entry":        "01000000" + entry[:38],
		"one byte too many":      "01000000" + entry + "00",
		"version 2":              "02000000" + entry,
		"allow and deny":         "01000000" + "07" + entry[2:],
		"neither allow nor deny": "01000000" + "04" + entry[2:],
		"no principal":           "01000000" + "02" + entry[2:],
		"two principals":         "01000000" + "0e" + entry[2:],
		"reserved tag bit":       "01000000" + "0601" + entry[4:],
		"reserved permission":    "01000000" + entry[:8] + "cf3701" + entry[14:],
		"reserved inherit bit":   "01000000" + entry[:16] + "16" + entry[18:],
	} {
		t.Run(name, func(t *testing.T) {
			acl, err := parseSynoACL(synoTestACL(t, value))
			rtest.Assert(t, err != nil, "no error, got %+v", acl)
		})
	}
}
