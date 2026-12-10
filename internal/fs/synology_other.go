//go:build !(linux && synology && (amd64 || arm64))

package fs

import "github.com/restic/restic/internal/data"

// nodeFillSynology is a no-op: DSM archive bits are only read by builds with
// the synology build tag.
func nodeFillSynology(_ *data.Node, _ string, _ func(format string, args ...any)) error {
	return nil
}

// nodeRestoreSynology is a no-op: DSM ACLs are only restored by builds with
// the synology build tag. The generic attribute is ignored, like on any build
// of upstream restic.
func nodeRestoreSynology(_ *data.Node, _ string, _ func(msg string), _ func(xattrName string) bool) error {
	return nil
}
