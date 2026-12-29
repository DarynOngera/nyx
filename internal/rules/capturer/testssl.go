package capturer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"nyx/internal/capture"
	"nyx/internal/toolrun"
)

const testSSLMaxFileBytes = 16 << 20

// TestSSL is the opt-in testssl.sh adapter. It runs against one https origin
// in the contained helper, writes JSON into the private work directory, and
// records only the bounded output file as an artifact.
type TestSSL struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (TestSSL) Name() string                     { return "testssl" }
func (TestSSL) Needs() []string                  { return nil }
func (TestSSL) Determinism() capture.Determinism { return capture.BestEffort }

func (t TestSSL) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	_, host, port, err := toolWebOrigin(in, "testssl", true)
	if err != nil {
		return nil, err
	}
	if in.Policy == nil {
		return nil, fmt.Errorf("testssl: no network policy")
	}
	tool, err := resolveToolPath(t.ToolPath, "testssl.sh", "testssl")
	if err != nil {
		return nil, err
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))

	return withToolWorkDir("testssl", func(dir string) (*capture.Record, error) {
		const outName = "testssl.json"
		args := append([]string{}, t.PrefixArgs...)
		args = append(args,
			"--jsonfile-pretty", outName,
			"--quiet", "--color", "0", "--nodns", "none", "--disable-rating",
			target,
		)
		res, err := toolrun.Run(ctx, toolrun.Spec{
			ToolPath:      tool,
			Args:          args,
			Env:           toolrun.EnvFor(dir),
			WorkDir:       dir,
			TargetHost:    host,
			TargetPort:    port,
			Timeout:       toolTimeout(t.Timeout, testSSLTimeout),
			RatePerMinute: in.RatePerMinute,
			Policy:        in.Policy,
			StdoutLimit:   1 << 20,
			StderrLimit:   maxToolStderrBytes,
		})
		if err != nil {
			return nil, fmt.Errorf("testssl: %w", err)
		}
		outPath := filepath.Join(dir, outName)
		data, rerr := readBoundedRegular(outPath, testSSLMaxFileBytes)
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				return &capture.Record{
					Stage:  "testssl",
					Status: "failed",
					Notes:  toolFailureNote("testssl", res),
				}, nil
			}
			return nil, fmt.Errorf("testssl: output file: %w", rerr)
		}
		if len(data) == 0 {
			return &capture.Record{
				Stage:  "testssl",
				Status: "failed",
				Notes:  concatenateNotes(toolFailureNote("testssl", res), "output file is empty"),
			}, nil
		}
		sha, werr := in.Store.Write(data)
		if werr != nil {
			return nil, fmt.Errorf("testssl: store output: %w", werr)
		}
		rec := &capture.Record{Stage: "testssl", Artifacts: []string{sha}}
		if res.TimedOut {
			rec.Status = "partial"
			rec.Notes = "tool timed out"
		} else if res.ExitCode != 0 {
			rec.Status = "partial"
			rec.Notes = fmt.Sprintf("tool exited with code %d", res.ExitCode)
		}
		return rec, nil
	})
}

func readBoundedRegular(path string, max int64) ([]byte, error) {
	li, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !li.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		cerr := f.Close()
		return nil, errors.Join(err, cerr)
	}
	if !fi.Mode().IsRegular() || !os.SameFile(li, fi) {
		cerr := f.Close()
		return nil, errors.Join(fmt.Errorf("file changed while opening"), cerr)
	}
	if fi.Size() > max {
		cerr := f.Close()
		return nil, errors.Join(fmt.Errorf("file is %d bytes, limit is %d", fi.Size(), max), cerr)
	}
	data, rerr := io.ReadAll(io.LimitReader(f, max+1))
	cerr := f.Close()
	if rerr == nil && int64(len(data)) > max {
		rerr = fmt.Errorf("file exceeds %d-byte limit", max)
	}
	if rerr != nil || cerr != nil {
		return nil, errors.Join(rerr, cerr)
	}
	return data, nil
}
