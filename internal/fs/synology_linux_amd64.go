//go:build synology

package fs

import "unsafe"

// Layout of struct SYNOSTAT on x86_64: archive_bit at 0xa4, measured on DSM 7.2.
const (
	synoStatArchiveBitOffset = 0xa4
	synoStatSize             = 208
)

// Compile-time checks: an index out of range here means synoStat does not
// match the kernel layout.
var (
	_ = [1]struct{}{}[unsafe.Offsetof(synoStat{}.ArchiveBit)-synoStatArchiveBitOffset]
	_ = [1]struct{}{}[unsafe.Sizeof(synoStat{})-synoStatSize]
)
