package report

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DrApkFile/plumb/internal/source"
)

// fakeNode answers vm/qfile with the given files.
func fakeNode(t *testing.T, files map[string]string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct {
			Params struct {
				Path string `json:"path"`
				Data string `json:"data"`
			} `json:"params"`
		}
		_ = json.Unmarshal(b, &req)
		d, _ := base64.StdEncoding.DecodeString(req.Params.Data)
		q := string(d)
		var data string
		if i := strings.LastIndexByte(q, '/'); i >= 0 && strings.HasSuffix(q, ".gno") {
			data = files[q[i+1:]]
		} else {
			var names []string
			for n := range files {
				names = append(names, n)
			}
			data = strings.Join(names, "\n")
		}
		out := map[string]any{"result": map[string]any{"response": map[string]any{"ResponseBase": map[string]any{"Data": []byte(data)}}}}
		_ = json.NewEncoder(w).Encode(out)
	}))
}

func TestCrossCheckNodesDisagree(t *testing.T) {
	good := map[string]string{"a.gno": "package a\nvar owner address\n"}
	liar := fakeNode(t, map[string]string{"a.gno": "package a\nvar owner address // edited\n"})
	defer liar.Close()
	same := fakeNode(t, good)
	defer same.Close()
	p := &source.Package{Name: "gno.land/r/x/a", Path: "gno.land/r/x/a", Remote: true, Files: good}
	var side Side
	fs := crossCheck(Options{Node: "https://primary", Check: []*source.Client{{Remote: same.URL}, {Remote: liar.URL}}}, p, &side)
	if len(fs) != 1 || fs[0].Rule != "PL22" || fs[0].Level != "high" || !strings.Contains(fs[0].Detail, "a.gno") {
		t.Fatalf("findings: %+v", fs)
	}
	if len(side.CheckedWith) != 2 {
		t.Fatalf("checked with: %v", side.CheckedWith)
	}
}
