//go:build linux && synology && (amd64 || arm64)

package fs

// A path in DSM's ACL mode has no permission bits of its own: the mode that
// stat reports is computed by the kernel from the ACL, for the owning user,
// the owning group and everyone. A shared folder whose ACL names other users
// and groups reads as mode 000, and so does everything that inherits from it.
// Restored outside DSM, where the ACL means nothing, such a tree is closed to
// its own owner.
//
// This file works out what the ACL of a path allows to at least one of the
// users and groups it names. The backup stores that in the owner bits of the
// node, see nodeFillSynology.
//
// The layout and the constants are those of include/uapi/linux/syno_acl_xattr_ds.h
// in Synology's GPL kernel source. The evaluation rules are not documented:
// they were measured on a DSM 7.2 x86_64 kernel, by reading the ACL the
// kernel reports and opening the path as the users and groups it names.

import (
	"encoding/binary"
	"fmt"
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

	// synoACEInheritOnly marks an entry that a folder passes on without
	// applying it to itself.
	synoACEInheritOnly = 0x1
	synoACEInheritAll  = 0xf

	// The low three permission bits are execute, write and read, in the
	// order of the mode bits. The others (append, delete, attributes,
	// permissions, ownership) have no mode bit.
	synoACEModeBits = 0x7
	synoACEPermAll  = 0x7fcf
)

// synoACE is one entry of a DSM ACL.
type synoACE struct {
	allow   bool
	kind    uint16 // one of synoACEUser ... synoACESystem
	perm    uint32
	inherit uint16
	id      uint32 // uid or gid of a user or group entry
}

// parseSynoACL decodes the value of system.syno_acl_inherit or
// system.syno_acl_self. An empty value is an ACL without entries.
func parseSynoACL(b []byte) ([]synoACE, error) {
	if len(b) == 0 {
		return nil, nil
	}
	if len(b) < synoACLHeaderSize || (len(b)-synoACLHeaderSize)%synoACESize != 0 {
		return nil, fmt.Errorf("unexpected size %d", len(b))
	}
	if version := binary.LittleEndian.Uint16(b); version != synoACLVersion {
		return nil, fmt.Errorf("unexpected version %d", version)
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
		}
		switch ace.kind {
		case synoACEUser, synoACEGroup, synoACEEveryone, synoACEOwner, synoACEAuthenticated, synoACESystem:
		default:
			return nil, fmt.Errorf("unexpected entry tag %#x", tag)
		}
		if ace.allow == (tag&synoACEDeny != 0) {
			return nil, fmt.Errorf("unexpected entry tag %#x", tag)
		}
		if ace.perm&^synoACEPermAll != 0 {
			return nil, fmt.Errorf("unexpected entry permissions %#x", ace.perm)
		}
		if ace.inherit&^synoACEInheritAll != 0 {
			return nil, fmt.Errorf("unexpected entry inherit mode %#x", ace.inherit)
		}
		acl = append(acl, ace)
	}
	return acl, nil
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
	if ace.inherit&synoACEInheritOnly != 0 {
		return false
	}
	switch ace.kind {
	case synoACEEveryone, synoACEAuthenticated:
		// Measured: the kernel applies "authenticated users" to every uid.
		return true
	}
	return ace.principal(owner) == p
}

// synoACLAccess returns what the ACL allows to p, as the rwx bits of a mode
// (0 to 7). owner is the uid of the path.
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

// synoACLAnyAccess returns the rwx bits that the ACL allows to at least one
// of the principals its entries name. Each principal is taken alone: a user
// outside the named groups, a member of one group, the owner, anybody else.
//
// The kernel also lists, for a folder, the entries that an ancestor keeps to
// itself (no inherit mode), with nothing to tell them from the entries that
// do apply. They are taken as they are listed, so the result can include
// what such an entry allows on the ancestor only.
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
