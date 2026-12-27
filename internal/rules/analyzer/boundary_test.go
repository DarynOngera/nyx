package analyzer

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// D-10 boundary: analyzer packages must not import net, os, os/exec, math/rand.
// The clock is a runtime concern; this test checks imports.
func TestBoundary(t *testing.T) {
	forbidden := map[string]bool{
		"net": true, "net/http": true, "os": true, "os/exec": true, "math/rand": true,
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		node, err := parser.ParseFile(fset, f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range node.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if forbidden[path] {
				t.Errorf("%s imports forbidden %q", f, path)
			}
		}
	}
}
