package runner

import (
	"os"
	"testing"

	"nyx/internal/worker"
)

func TestMain(m *testing.M) {
	if len(os.Args) >= 2 && os.Args[1] == "__worker" {
		os.Exit(worker.Main(os.Args[2:]))
	}
	os.Exit(m.Run())
}
