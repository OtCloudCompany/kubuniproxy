package version

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	old := Version
	t.Cleanup(func() { Version = old })
	Version = "v1.2.3"

	got := String()
	if !strings.HasPrefix(got, "kubuniproxy v1.2.3 ") {
		t.Fatalf("String() = %q, want prefix %q", got, "kubuniproxy v1.2.3 ")
	}
}
