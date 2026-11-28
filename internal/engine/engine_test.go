package engine

import (
	"strings"
	"testing"
)

func TestUnifiedDiff(t *testing.T) {
	old := "a\nb\nc\nd\ne\nf\ng\nh\n"
	cur := "a\nb\nc\nd\nE\nf\ng\nh\n"
	d := unifiedDiff("pkg/x.go", old, cur)
	for _, want := range []string{"--- a/pkg/x.go", "+++ b/pkg/x.go", "-e", "+E", "@@"} {
		if !strings.Contains(d, want) {
			t.Errorf("diff missing %q:\n%s", want, d)
		}
	}
	if unifiedDiff("x", old, old) != "" {
		t.Error("identical content must produce an empty diff")
	}
}
