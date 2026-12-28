package analyze

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCorpus reads every package under $PLUMB_CORPUS (for example a gno
// checkout's examples/ folder) and reports files the parser cannot read and
// self-comparisons that are not clean. Skipped when the variable is unset.
func TestCorpus(t *testing.T) {
	root := os.Getenv("PLUMB_CORPUS")
	if root == "" {
		t.Skip("set PLUMB_CORPUS to a folder of gno packages")
	}
	pkgs, files, unparsed := 0, 0, 0
	var prev *Shape
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		ents, _ := os.ReadDir(p)
		m := map[string]string{}
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".gno") {
				b, _ := os.ReadFile(filepath.Join(p, e.Name()))
				m[e.Name()] = string(b)
			}
		}
		if len(m) == 0 {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		s := Extract(rel, m, "")
		pkgs++
		files += len(m)
		unparsed += len(s.Unparsed)
		for _, u := range s.Unparsed {
			t.Logf("unparsed: %s/%s", rel, u)
		}
		if fs := Compare(s, s); len(fs) != 0 {
			t.Errorf("%s compared with itself gave %d findings", rel, len(fs))
		}
		// Unrelated packages compared both ways: must not crash.
		if prev != nil {
			Compare(prev, s)
			Compare(s, prev)
		}
		prev = s
		return nil
	})
	t.Logf("%d packages, %d files, %d unparsed", pkgs, files, unparsed)
}
