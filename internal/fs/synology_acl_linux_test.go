//go:build linux && synology && (amd64 || arm64)

package fs

import (
	"encoding/hex"
	"testing"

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

// synoKernelVectors are values of system.syno_acl_inherit read on DSM 7.2
// (kernel 3.10.108, x86_64), each with the uid and the stat mode of the path
// and with what the kernel allowed to each principal: the path was opened for
// reading and for writing and checked with access(X_OK) by a process running
// as that uid or with that supplementary group. any is what the entries allow
// to at least one of the principals they name.
var synoKernelVectors = []struct {
	name  string
	acl   string
	owner uint32
	mode  uint32
	want  map[string]string
	any   string
}{
	// perm 0x1
	{name: "exec bit", acl: "0100000006000000010000000000000049ee000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "--x", "nobody": "---"}, any: "--x"},
	// perm 0x2
	{name: "write bit", acl: "0100000006000000020000000000000049ee000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "-w-", "nobody": "---"}, any: "-w-"},
	// perm 0x4
	{name: "read bit", acl: "0100000006000000040000000000000049ee000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "r--", "nobody": "---"}, any: "r--"},
	// deny one user everything, allow a user and a group read/write: the shape of a DSM shared folder
	{name: "shared folder", acl: "0100000005000000cf7f0000060000004aee00000000000006000000cf3700000600000049ee0000000000000a000000cf3700000600000031f2000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "rwx", "user2": "---", "nobody": "---", "group1": "rwx"}, any: "rwx"},
	// a user and a group, read only
	{name: "read only", acl: "0100000006000000c50100000000000049ee0000000000000a000000c50100000000000031f2000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "r-x", "user2": "---", "nobody": "---", "group1": "r-x"}, any: "r-x"},
	{name: "user and group add up", acl: "0100000006000000040000000000000049ee0000000000000a000000020000000000000031f2000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "r--", "user2": "---", "nobody": "---", "group1": "-w-"}, any: "rw-"},
	// the first entry that names a bit decides
	{name: "allow before deny", acl: "0100000006000000070000000000000049ee00000000000005000000020000000000000049ee000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "rwx", "user2": "---", "nobody": "---", "group1": "---"}, any: "rwx"},
	{name: "deny before allow", acl: "0100000005000000020000000000000049ee00000000000006000000070000000000000049ee000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "r-x", "user2": "---", "nobody": "---", "group1": "---"}, any: "r-x"},
	{name: "allow, deny, allow", acl: "0100000006000000040000000000000049ee00000000000005000000020000000000000049ee00000000000006000000020000000000000049ee000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "r--", "user2": "---", "nobody": "---", "group1": "---"}, any: "r--"},
	{name: "deny everyone first", acl: "01000000110000000200000000000000ffffffff0000000006000000070000000000000049ee000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "r-x", "user2": "---", "nobody": "---", "group1": "---"}, any: "r-x"},
	{name: "deny authenticated users first", acl: "01000000410000000200000000000000ffffffff0000000006000000070000000000000049ee000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "r-x", "user2": "---", "nobody": "---", "group1": "---"}, any: "r-x"},
	// only members of the group lose the bit
	{name: "deny a group first", acl: "0100000009000000020000000000000031f200000000000006000000070000000000000049ee000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "rwx", "user2": "---", "nobody": "---", "group1": "---"}, any: "rwx"},
	// the user is the owner
	{name: "deny the owner first", acl: "01000000210000000200000000000000ffffffff0000000006000000070000000000000049ee000000000000", owner: 61001, mode: 0o500,
		want: map[string]string{"user1": "r-x", "user2": "---", "nobody": "---", "group1": "---"}, any: "r-x"},
	{name: "deny the owner first, other owner", acl: "01000000210000000200000000000000ffffffff0000000006000000070000000000000049ee000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "rwx", "user2": "---", "nobody": "---", "group1": "---"}, any: "rwx"},
	{name: "deny a user before everyone", acl: "0100000005000000040000000000000049ee000000000000120000000400000000000000ffffffff00000000", owner: 0, mode: 0o444,
		want: map[string]string{"user1": "---", "user2": "r--", "nobody": "r--", "group1": "r--"}, any: "r--"},
	{name: "everyone before deny a user", acl: "01000000120000000400000000000000ffffffff0000000005000000040000000000000049ee000000000000", owner: 0, mode: 0o444,
		want: map[string]string{"user1": "r--", "user2": "r--", "nobody": "r--", "group1": "r--"}, any: "r--"},
	{name: "owner entry, owned by the user", acl: "0100000022000000cf7f000000000000ffffffff00000000", owner: 61001, mode: 0o700,
		want: map[string]string{"user1": "rwx", "user2": "---", "nobody": "---", "group1": "---"}, any: "rwx"},
	{name: "owner entry, owned by root", acl: "0100000022000000cf7f000000000000ffffffff00000000", owner: 0, mode: 0o700,
		want: map[string]string{"user1": "---", "user2": "---", "nobody": "---", "group1": "---"}, any: "rwx"},
	// applies to every uid
	{name: "authenticated users", acl: "0100000042000000c501000000000000ffffffff00000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "r-x", "user2": "r-x", "nobody": "r-x", "group1": "r-x"}, any: "r-x"},
	// applies to no ordinary uid
	{name: "system", acl: "0100000082000000c501000000000000ffffffff00000000", owner: 0, mode: 0o550,
		want: map[string]string{"user1": "---", "user2": "---", "nobody": "---", "group1": "---"}, any: "r-x"},
	{name: "deny only", acl: "0100000005000000cf7f00000000000049ee000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "---", "user2": "---", "nobody": "---", "group1": "---"}, any: "---"},
	// own entries come first
	{name: "inherited deny, own allow", acl: "0100000006000000070000000000000049ee00000000000005000000020000000000000049ee00000100000006000000050000000000000049ee000001000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "rwx", "nobody": "---"}, any: "rwx"},
	{name: "inherited allow, own deny", acl: "0100000005000000020000000000000049ee00000000000006000000070000000000000049ee000001000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "r-x", "nobody": "---"}, any: "r-x"},
	{name: "three levels", acl: "0100000009000000040000000000000031f200000000000006000000020000000000000049ee00000000000005000000020000000000000049ee00000200000006000000070000000000000049ee0000020000000a000000050000000000000031f2000002000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "rwx", "nobody": "---", "group1": "--x"}, any: "rwx"},
	// an inherit-only entry does not apply to the folder itself
	{name: "inherit only", acl: "0100000006000000070000000700000049ee00000000000006000000010000000000000049ee000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "--x", "nobody": "---"}, any: "--x"},
	// without inherit-only the entry applies to the folder too
	{name: "files only", acl: "0100000006000000070000000200000049ee00000000000006000000010000000000000049ee000000000000", owner: 0, mode: 0o000,
		want: map[string]string{"user1": "rwx", "nobody": "---"}, any: "rwx"},
	// the kernel adds a user entry for the owner next to the inherit-only owner entry
	{name: "inherited owner entry", acl: "0100000022000000cf7f000007000000ffffffff0100000006000000cf7f000000000000000000000100000006000000050000000600000049ee000001000000120000000100000006000000ffffffff01000000", owner: 0, mode: 0o711,
		want: map[string]string{"user1": "r-x", "nobody": "--x", "group1": "--x"}, any: "rwx"},
	// entries made up by the kernel from the mode of the parent
	{name: "below a folder in Linux mode", acl: "0100000006000000cf270000000000004aee0000010000000a000000c50100000000000031f2000001000000", owner: 61001, mode: 0o000,
		want: map[string]string{"user1": "---", "user2": "rwx", "nobody": "---", "group1": "r-x"}, any: "rwx"},
}

// A1: the evaluation gives every principal what the DSM kernel gave it.
func TestSynologyACLAccess(t *testing.T) {
	for _, tc := range synoKernelVectors {
		t.Run(tc.name, func(t *testing.T) {
			acl, err := parseSynoACL(synoTestACL(t, tc.acl))
			rtest.OK(t, err)
			for name, want := range tc.want {
				got := synoRWX(synoACLAccess(acl, tc.owner, synoTestPrincipals[name]))
				rtest.Assert(t, got == want, "%v: got %v, the kernel allowed %v", name, got, want)
			}
		})
	}
}

// A2: the union never holds a bit that no named principal has, and holds
// every bit that one of them has.
func TestSynologyACLAnyAccess(t *testing.T) {
	for _, tc := range synoKernelVectors {
		t.Run(tc.name, func(t *testing.T) {
			acl, err := parseSynoACL(synoTestACL(t, tc.acl))
			rtest.OK(t, err)
			got := synoACLAnyAccess(acl, tc.owner)
			rtest.Equals(t, tc.any, synoRWX(got))
			for name, allowed := range tc.want {
				for i, c := range []byte(allowed) {
					rtest.Assert(t, c == '-' || got&(4>>i) != 0, "%v has %v, the union is %v", name, allowed, synoRWX(got))
				}
			}
		})
	}

	t.Run("no entries", func(t *testing.T) {
		acl, err := parseSynoACL(nil)
		rtest.OK(t, err)
		rtest.Equals(t, uint32(0), synoACLAnyAccess(acl, 0))
	})
}

// A3: for a folder the kernel also lists the entries an ancestor keeps to
// itself, and they read exactly like inherited entries that do apply. These
// are the same bytes, read on two folders: below a parent with a "this folder
// only" entry for uid 61001 the kernel allowed --x to that uid, below a parent
// with the same entry in "child folders and files, no propagation" mode it
// allowed rwx. The evaluation can not tell them apart and follows the list.
func TestSynologyACLListedButNotApplied(t *testing.T) {
	const listed = "0100000006000000070000000000000049ee0000010000000a000000050000000600000031f2000001000000120000000100000006000000ffffffff01000000"
	acl, err := parseSynoACL(synoTestACL(t, listed))
	rtest.OK(t, err)
	rtest.Equals(t, "rwx", synoRWX(synoACLAccess(acl, 0, synoTestPrincipals["user1"])))
	rtest.Equals(t, "r-x", synoRWX(synoACLAccess(acl, 0, synoTestPrincipals["group1"])))
	rtest.Equals(t, "--x", synoRWX(synoACLAccess(acl, 0, synoTestPrincipals["nobody"])))
}

// A4: anything that is not the layout measured on DSM is refused.
func TestSynologyACLParse(t *testing.T) {
	const entry = "06000000cf3700000600000049ee000002000000"

	acl, err := parseSynoACL(synoTestACL(t, "01000000"+entry+"110000000200000000000000ffffffff00000000"))
	rtest.OK(t, err)
	rtest.Equals(t, []synoACE{
		{allow: true, kind: synoACEUser, perm: 0x37cf, inherit: 0x6, id: 61001},
		{allow: false, kind: synoACEEveryone, perm: 0x2, inherit: 0, id: 0xffffffff},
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
