package capturer

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nyx/internal/capture"
	"nyx/internal/toolout"
	"nyx/internal/toolrun"
)

// HTTPX is the opt-in httpx adapter. It is contained by toolrun and only
// describes endpoint facts; it never sends identity credentials.
type HTTPX struct {
	ToolPath   string
	PrefixArgs []string
	Timeout    time.Duration
}

func (HTTPX) Name() string                     { return "httpx" }
func (HTTPX) Needs() []string                  { return nil }
func (HTTPX) Determinism() capture.Determinism { return capture.BestEffort }

func (h HTTPX) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	scheme, host, port, err := toolWebOrigin(in, "httpx", false)
	if err != nil {
		return nil, err
	}
	if in.Policy == nil {
		return nil, fmt.Errorf("httpx: no network policy")
	}
	tool, err := resolveToolPath(h.ToolPath, "httpx")
	if err != nil {
		return nil, err
	}
	paths := toolRequestPaths(in)
	u, err := url.Parse(in.Target.Origin)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("httpx: invalid origin")
	}
	var list strings.Builder
	for _, p := range paths {
		list.WriteString(scheme)
		list.WriteString("://")
		list.WriteString(u.Host)
		list.WriteString(p)
		list.WriteByte('\n')
	}

	return withToolWorkDir("httpx", func(dir string) (*capture.Record, error) {
		listName := "targets.txt"
		if err := os.WriteFile(filepath.Join(dir, listName), []byte(list.String()), 0o600); err != nil {
			return nil, fmt.Errorf("httpx: write target list: %w", err)
		}
		reqTimeout := in.Timeout
		if reqTimeout <= 0 {
			reqTimeout = 10 * time.Second
		}
		secs := int((reqTimeout + time.Second - 1) / time.Second)
		if secs < 1 {
			secs = 1
		}
		if secs > 300 {
			secs = 300
		}
		threads := in.Concurrency
		if threads <= 0 {
			threads = 1
		}
		if threads > 16 {
			threads = 16
		}
		args := append([]string{}, h.PrefixArgs...)
		args = append(args,
			"-json", "-silent", "-nc", "-duc",
			"-sc", "-ct", "-title", "-server", "-td",
			"-timeout", strconv.Itoa(secs),
			"-threads", strconv.Itoa(threads),
			"-retries", "0",
			"-random-agent=false",
			"-probe", "-nfs",
			"-l", listName,
		)
		if in.RatePerMinute > 0 {
			args = append(args[:len(args)-2], append([]string{"-rlm", strconv.Itoa(in.RatePerMinute)}, args[len(args)-2:]...)...)
		}
		res, err := toolrun.Run(ctx, toolrun.Spec{
			ToolPath:      tool,
			Args:          args,
			Env:           toolrun.EnvFor(dir),
			WorkDir:       dir,
			TargetHost:    host,
			TargetPort:    port,
			Timeout:       toolTimeout(h.Timeout, httpXTimeout),
			RatePerMinute: in.RatePerMinute,
			Policy:        in.Policy,
			StdoutLimit:   maxToolOutputBytes,
			StderrLimit:   maxToolStderrBytes,
		})
		if err != nil {
			return nil, fmt.Errorf("httpx: %w", err)
		}
		rec := &capture.Record{Stage: "httpx"}
		if len(res.Stdout) > 0 {
			sha, werr := in.Store.Write(res.Stdout)
			if werr != nil {
				return nil, fmt.Errorf("httpx: store output: %w", werr)
			}
			rec.Artifacts = []string{sha}
		}
		rows, perr := toolout.ParseHTTPX(res.Stdout)
		var status, notes string
		switch {
		case perr != nil:
			status = "failed"
			notes = "invalid tool output: " + sanitizeToolNote(perr.Error(), 256)
		case len(rows) == 0:
			status = "failed"
			notes = toolFailureNote("httpx", res)
		default:
			failed := 0
			for _, r := range rows {
				if r.Failed {
					failed++
				}
			}
			switch {
			case failed == len(rows):
				status = "failed"
				notes = fmt.Sprintf("all %d endpoint probe(s) failed", len(rows))
			case failed > 0:
				status = "partial"
				notes = fmt.Sprintf("%d of %d endpoint probe(s) failed", failed, len(rows))
			}
			if res.TimedOut {
				if status == "" {
					status = "partial"
				}
				notes = concatenateNotes(notes, "tool timed out")
			} else if res.ExitCode != 0 {
				if status == "" {
					status = "partial"
				}
				notes = concatenateNotes(notes, fmt.Sprintf("tool exited with code %d", res.ExitCode))
			}
		}
		if status != "" && len(res.Stderr) > 0 && perr == nil && len(rows) == 0 {
			notes = concatenateNotes(notes, "stderr: "+sanitizeToolNote(string(res.Stderr), 256))
		}
		rec.Status = status
		rec.Notes = notes
		return rec, nil
	})
}
