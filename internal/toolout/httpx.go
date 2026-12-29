// Package toolout parses machine-readable output from external tools. It
// contains no target-facing or process-spawning code so analyzers can import
// it while remaining isolated from the network and filesystem.
package toolout

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
)

const (
	// MaxHTTPXRows bounds the number of endpoint rows processed from one tool
	// artifact.
	MaxHTTPXRows = 10000
	maxHTTPXLine = 1 << 20
)

// HTTPXRow is the subset of httpx JSONL fields used as facts. Timing and
// host-specific metadata are deliberately omitted.
type HTTPXRow struct {
	URL         string   `json:"url"`
	Input       string   `json:"input"`
	Path        string   `json:"path"`
	Title       string   `json:"title"`
	Webserver   string   `json:"webserver"`
	ContentType string   `json:"content_type"`
	StatusCode  int      `json:"status_code"`
	Tech        []string `json:"tech"`
	Failed      bool     `json:"failed"`
	Error       string   `json:"error"`
	Line        int      `json:"-"`
}

// ParseHTTPX parses httpx -json output (JSON Lines). It rejects malformed lines
// and oversized input rather than silently inventing facts.
func ParseHTTPX(data []byte) ([]HTTPXRow, error) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), maxHTTPXLine)
	var rows []HTTPXRow
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if len(rows) >= MaxHTTPXRows {
			return nil, fmt.Errorf("httpx output exceeds %d rows", MaxHTTPXRows)
		}
		var row HTTPXRow
		if err := json.Unmarshal(line, &row); err != nil {
			return nil, fmt.Errorf("httpx output line %d: invalid JSON", lineNo)
		}
		if row.URL == "" && row.Path == "" && row.Input == "" {
			return nil, fmt.Errorf("httpx output line %d: missing url/path", lineNo)
		}
		row.Line = lineNo
		rows = append(rows, row)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("httpx output: %w", err)
	}
	return rows, nil
}
