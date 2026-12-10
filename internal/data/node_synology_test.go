package data

import (
	"encoding/json"
	"testing"
)

// A snapshot written by a synology build must restore without a warning on
// every other build: the attribute type is known everywhere, only handled on DSM.
func TestSynologyArchiveBitsIsKnown(t *testing.T) {
	unknownGenericAttributesHandlingHistory.Delete(TypeSynologyArchiveBits)
	t.Cleanup(func() { unknownGenericAttributesHandlingHistory.Delete(TypeSynologyArchiveBits) })

	attrs := map[GenericAttributeType]json.RawMessage{
		TypeSynologyArchiveBits: json.RawMessage("832"),
	}
	err := HandleAllUnknownGenericAttributesFound(attrs, func(msg string) {
		t.Errorf("unexpected warning: %s", msg)
	})
	if err != nil {
		t.Fatal(err)
	}
	if os := genericAttributesForOS[TypeSynologyArchiveBits]; os != "synology" {
		t.Fatalf("registered OS type = %q, want %q", os, "synology")
	}
}
