//go:build linux && synology && (amd64 || arm64)

package fs

// A path in DSM's ACL mode has no permission bits of its own: the mode that
// stat reports is computed by the kernel from the ACL, for the owning user,
// the owning group and everyone. A shared folder whose ACL names other users
// and groups reads as mode 000, and so does everything that inherits from it.
// Restored outside DSM, where the ACL means nothing, such a tree is closed to
// its own owner.
//
// This file works out the mode that says what the ACL of a path allows: for
// the owner bits, to at least one of the users and groups the ACL names; for
// the group bits, to a member of the owning group; for the other bits, to
// everyone. The backup stores it in the node, see nodeFillSynology.
//
// The layout and the constants are those of include/uapi/linux/syno_acl_xattr_ds.h
// in Synology's GPL kernel source. The evaluation rules are not documented:
// they were measured on a DSM 7.2 x86_64 kernel, by reading the ACL the
// kernel reports and opening the path as the users and groups it names.

import (
	"encoding/binary"
	"fmt"
	"os"
)

const (
	// synoACLEffectiveXattr is computed by the kernel and not listed by
	// listxattr: the entries of the path itself, then the ones it inherits,
	// nearest folder first. That is the order in which the kernel applies them.
	synoACLEffectiveXattr = "system.syno_acl_inherit"

	synoACLVersion    = 1
	synoACLHeaderSize = 4
	synoACESize       = 20

	// An entry allows or denies, and names one kind of principal.
	synoACEDeny          = 0x01
	synoACEAllow         = 0x02
	synoACEUser          = 0x04
	synoACEGroup         = 0x08
	synoACEEveryone      = 0x10
	synoACEOwner         = 0x20
	synoACEAuthenticated = 0x40
	synoACESystem        = 0x80

	// The inherit mode of an entry: which children of a folder get it. An
	// inherit-only entry does not apply to the folder itself. Without
	// propagation the children get it and do not pass it on. Mode 0 on a
	// folder's own entry is "this folder only".
	synoACEInheritOnly  = 0x1
	synoACENoPropagate  = 0x8
	synoACEInheritAll   = 0xf
	synoACEThisPathOnly = 0

	// The low three permission bits are execute, write and read, in the
	// order of the mode bits. The others (append, delete, attributes,
	// permissions, ownership) have no mode bit.
	synoACEModeBits = 0x7
	synoACEPermAll  = 0x7fcf
)

// synoACLLayoutError says that an ACL is not laid out, or not put together,
// the way this code knows.
type synoACLLayoutError struct {
	msg string
}

func (e *synoACLLayoutError) Error() string { return e.msg }

func synoACLLayoutErrorf(format string, args ...any) error {
	return &synoACLLayoutError{fmt.Sprintf(format, args...)}
}

// synoACE is one entry of a DSM ACL.
type synoACE struct {
	allow   bool
	kind    uint16 // one of synoACEUser ... synoACESystem
	perm    uint32
	inherit uint16
	id      uint32 // uid or gid of a user or group entry
	level   uint32 // 0 for an entry of the path itself, else how many folders up it comes from
}

// parseSynoACL decodes the value of system.syno_acl_inherit or
// system.syno_acl_self. An empty value is an ACL without entries.
func parseSynoACL(b []byte) ([]synoACE, error) {
	if len(b) == 0 {
		return nil, nil
	}
	if len(b) < synoACLHeaderSize || (len(b)-synoACLHeaderSize)%synoACESize != 0 {
		return nil, synoACLLayoutErrorf("unexpected size %d", len(b))
	}
	if version := binary.LittleEndian.Uint16(b); version != synoACLVersion {
		return nil, synoACLLayoutErrorf("unexpected version %d", version)
	}

	acl := make([]synoACE, 0, (len(b)-synoACLHeaderSize)/synoACESize)
	for b = b[synoACLHeaderSize:]; len(b) > 0; b = b[synoACESize:] {
		tag := binary.LittleEndian.Uint16(b)
		ace := synoACE{
			allow:   tag&synoACEAllow != 0,
			kind:    tag &^ (synoACEAllow | synoACEDeny),
			perm:    binary.LittleEndian.Uint32(b[4:]),
			inherit: binary.LittleEndian.Uint16(b[8:]),
			id:      binary.LittleEndian.Uint32(b[12:]),
			level:   binary.LittleEndian.Uint32(b[16:]),
		}
		switch ace.kind {
		case synoACEUser, synoACEGroup, synoACEEveryone, synoACEOwner, synoACEAuthenticated, synoACESystem:
		default:
			return nil, synoACLLayoutErrorf("unexpected entry tag %#x", tag)
		}
		if ace.allow == (tag&synoACEDeny != 0) {
			return nil, synoACLLayoutErrorf("unexpected entry tag %#x", tag)
		}
		if ace.perm&^synoACEPermAll != 0 {
			return nil, synoACLLayoutErrorf("unexpected entry permissions %#x", ace.perm)
		}
		if ace.inherit&^synoACEInheritAll != 0 {
			return nil, synoACLLayoutErrorf("unexpected entry inherit mode %#x", ace.inherit)
		}
		acl = append(acl, ace)
	}
	return acl, nil
}

// sameRule reports whether two entries say the same thing about the same
// principal, whatever their inherit mode and level.
func (ace synoACE) sameRule(other synoACE) bool {
	return ace.allow == other.allow && ace.kind == other.kind && ace.id == other.id && ace.perm == other.perm
}

// synoACLHandedDown returns the entries of a folder itself that a child folder
// lists without inherit mode: the ones the folder keeps to itself, which the
// child does not get, and the ones without propagation, which it does.
func synoACLHandedDown(acl []synoACE) []synoACE {
	var own []synoACE
	for _, ace := range acl {
		if ace.level == 0 && (ace.inherit == synoACEThisPathOnly || ace.inherit&synoACENoPropagate != 0) {
			own = append(own, ace)
		}
	}
	return own
}

// synoACLApplicable returns the entries of acl, the value of
// system.syno_acl_inherit of a path, that the kernel applies to that path, in
// order. owner is the uid of the path. parentOwn returns the entries of the
// parent folder itself; it is only called when the list can not be read
// without them.
//
// Measured: the list of a file holds what applies to it. The list of a folder
// also holds entries the folder only passes on, marked inherit-only, and the
// entries its ancestors keep to themselves ("this folder only"), which the
// kernel does not apply to it and lists without inherit mode. An inherited
// entry that does apply has an inherit mode, with two exceptions that look
// the same as those:
//   - an inherited owner entry shows as an inherit-only owner entry followed
//     by a user entry for the owner of the path;
//   - an entry that the parent hands down without propagation. Only the
//     inherit mode of the parent's own entry tells it from one the parent
//     keeps to itself.
func synoACLApplicable(acl []synoACE, isDir bool, owner uint32, parentOwn func() ([]synoACE, error)) ([]synoACE, error) {
	var (
		applicable = make([]synoACE, 0, len(acl))
		parent     []synoACE
		haveParent bool
	)
	for i, ace := range acl {
		if ace.inherit&synoACEInheritOnly != 0 {
			continue
		}
		if !isDir || ace.level == 0 || ace.inherit != synoACEThisPathOnly {
			applicable = append(applicable, ace)
			continue
		}

		if i > 0 && ace.kind == synoACEUser && ace.id == owner {
			if prev := acl[i-1]; prev.kind == synoACEOwner && prev.inherit&synoACEInheritOnly != 0 &&
				prev.level == ace.level && prev.allow == ace.allow && prev.perm == ace.perm {
				applicable = append(applicable, ace)
				continue
			}
		}
		if ace.level > 1 {
			// An entry without propagation stops at the children of its folder.
			continue
		}

		if !haveParent {
			var err error
			if parent, err = parentOwn(); err != nil {
				return nil, err
			}
			haveParent = true
		}
		found, handedDown := false, false
		for _, own := range parent {
			if own.level == 0 && own.sameRule(ace) {
				found = true
				handedDown = handedDown || own.inherit&synoACENoPropagate != 0
			}
		}
		if !found {
			return nil, synoACLLayoutErrorf("an entry inherited from the parent folder is not among its entries")
		}
		if handedDown {
			applicable = append(applicable, ace)
		}
	}
	return applicable, nil
}

// synoPrincipal is who asks for access: a user, the members of a group, the
// system, or, with kind 0, somebody that no user or group entry names.
type synoPrincipal struct {
	kind uint16
	id   uint32
}

// principal returns who the entry is about. owner is the uid of the path.
func (ace synoACE) principal(owner uint32) synoPrincipal {
	switch ace.kind {
	case synoACEUser, synoACEGroup:
		return synoPrincipal{ace.kind, ace.id}
	case synoACEOwner:
		return synoPrincipal{synoACEUser, owner}
	case synoACESystem:
		return synoPrincipal{synoACESystem, 0}
	}
	return synoPrincipal{}
}

// appliesTo reports whether the kernel applies the entry to p.
func (ace synoACE) appliesTo(p synoPrincipal, owner uint32) bool {
	switch ace.kind {
	case synoACEEveryone, synoACEAuthenticated:
		// Measured: the kernel applies "authenticated users" to every uid.
		return true
	}
	return ace.principal(owner) == p
}

// synoACLAccess returns what the entries, the result of synoACLApplicable,
// allow to p, as the rwx bits of a mode (0 to 7). owner is the uid of the path.
//
// Measured: the kernel walks the entries in order, and for each permission
// bit the first entry that applies to the caller and names the bit decides.
// DSM writes deny entries before allow entries, and the entries of a path
// come before the ones it inherits, so a deny wins on the same folder and the
// nearer folder wins otherwise.
func synoACLAccess(acl []synoACE, owner uint32, p synoPrincipal) uint32 {
	var allowed, denied uint32
	for _, ace := range acl {
		if !ace.appliesTo(p, owner) {
			continue
		}
		bits := ace.perm & synoACEModeBits
		if ace.allow {
			allowed |= bits &^ denied
		} else {
			denied |= bits &^ allowed
		}
	}
	return allowed
}

// synoACLAnyAccess returns the rwx bits that the entries allow to at least
// one of the principals they name. Each principal is taken alone: a user
// outside the named groups, a member of one group, the owner, anybody else.
func synoACLAnyAccess(acl []synoACE, owner uint32) uint32 {
	var access uint32
	for i, ace := range acl {
		p := ace.principal(owner)
		seen := false
		for _, earlier := range acl[:i] {
			if earlier.principal(owner) == p {
				seen = true
				break
			}
		}
		if !seen {
			access |= synoACLAccess(acl, owner, p)
		}
	}
	return access
}

// synoACLMode returns the permission bits that say what the entries, the
// result of synoACLApplicable, allow on a path owned by uid and gid: the owner
// bits what at least one principal gets, the group bits what a member of the
// owning group gets, the other bits what everyone gets.
//
// The group and other bits are the ones the kernel reports for the path,
// except where the kernel's own are wrong: it reports an entry for uid 0 or
// gid 0 as access for everybody and a system entry as access for the owning
// user and group, and it leaves out the entries for authenticated users.
func synoACLMode(acl []synoACE, uid, gid uint32) os.FileMode {
	owner := synoACLAnyAccess(acl, uid)
	group := synoACLAccess(acl, uid, synoPrincipal{synoACEGroup, gid})
	other := synoACLAccess(acl, uid, synoPrincipal{})
	return os.FileMode(owner<<6 | group<<3 | other)
}
