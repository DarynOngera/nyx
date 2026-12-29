package capturer

import (
	"os"
	"testing"

	"nyx/internal/toolrun"
)

func TestMain(m *testing.M) {
	if handled, code := toolrun.MaybeHelper(os.Args[1:]); handled {
		os.Exit(code)
	}
	os.Exit(m.Run())
}
