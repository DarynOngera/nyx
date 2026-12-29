package runner

import (
	"os"
	"path/filepath"
	"testing"

	"nyx/internal/toolrun"
	"nyx/internal/worker"
)

func TestMain(m *testing.M) {
	if handled, code := toolrun.MaybeHelper(os.Args[1:]); handled {
		os.Exit(code)
	}
	if len(os.Args) >= 2 && os.Args[1] == "__worker" {
		os.Exit(worker.Main(os.Args[2:]))
	}
	if len(os.Args) > 0 {
		switch filepath.Base(os.Args[0]) {
		case "httpx":
			os.Exit(fakeHTTPXMain(os.Args[1:]))
		case "testssl.sh":
			os.Exit(fakeTestSSLMain(os.Args[1:]))
		}
	}
	os.Exit(m.Run())
}
