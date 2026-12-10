//go:build synology

package fs

import "unsafe"

// Layout of struct SYNOSTAT on arm64 (asm-generic struct stat, 128 bytes):
// archive_bit at 0x94. Derived from Synology's GPL kernel source, not
// measured on hardware.
const (
	synoStatArchiveBitOffset = 0x94
	synoStatSize             = 192
)

// Compile-time checks: an index out of range here means synoStat does not
// match the kernel layout.
var (
	_ = [1]struct{}{}[unsafe.Offsetof(synoStat{}.ArchiveBit)-synoStatArchiveBitOffset]
	_ = [1]struct{}{}[unsafe.Sizeof(synoStat{})-synoStatSize]
)
