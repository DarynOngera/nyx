package capturer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"nyx/internal/capture"
)

type HTTP struct {
	Timeout      time.Duration
	MaxRedirects int
	MaxBodyBytes int64
}

func (HTTP) Name() string                     { return "http" }
func (HTTP) Needs() []string                  { return []string{"resolve"} }
func (HTTP) Determinism() capture.Determinism { return capture.Guaranteed }

type httpHop struct {
	URL      string `json:"url"`
	Method   string `json:"method"`
	Status   int    `json:"status"`
	Location string `json:"location,omitempty"`
	Artifact string `json:"artifact,omitempty"`
	Error    string `json:"error,omitempty"`
}

func (h HTTP) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	if in.Target.Origin == "" {
		return nil, fmt.Errorf("http: no origin")
	}
	u, err := url.Parse(in.Target.Origin)
	if err != nil {
		return nil, err
	}
	timeout := h.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	maxRedir := h.MaxRedirects
	if maxRedir == 0 {
		maxRedir = 5
	}
	maxBody := h.MaxBodyBytes
	if maxBody == 0 {
		maxBody = 2 * 1024 * 1024
	}

	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS10,
		ServerName:         u.Hostname(),
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	}

	var hops []httpHop
	var artifacts []string
	path := "/"

	for i := 0; i <= maxRedir; i++ {
		hop := httpHop{URL: u.Scheme + "://" + u.Host + path, Method: "GET"}

		d := in.Policy.Dialer()
		d.Timeout = timeout
		conn, derr := d.DialContext(ctx, "tcp", u.Host)
		if derr != nil {
			hop.Error = "dial: " + derr.Error()
			hops = append(hops, hop)
			break
		}
		tc := tls.Client(conn, cfg)
		if herr := tc.HandshakeContext(ctx); herr != nil {
			conn.Close()
			hop.Error = "tls: " + herr.Error()
			hops = append(hops, hop)
			break
		}

		req := fmt.Sprintf(
			"GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: nyx/0.3.0-dev\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
			path, u.Host,
		)
		if _, werr := tc.Write([]byte(req)); werr != nil {
			tc.Close()
			hop.Error = "write: " + werr.Error()
			hops = append(hops, hop)
			break
		}

		var raw bytes.Buffer
		tee := io.TeeReader(tc, &raw)
		resp, rerr := http.ReadResponse(bufio.NewReader(tee), nil)
		if rerr != nil {
			tc.Close()
			hop.Error = "read: " + rerr.Error()
			hops = append(hops, hop)
			break
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
		resp.Body.Close()
		tc.Close()

		sha, werr := in.Store.Write(raw.Bytes())
		if werr != nil {
			return nil, werr
		}
		hop.Status = resp.StatusCode
		hop.Artifact = sha
		artifacts = append(artifacts, sha)

		loc := resp.Header.Get("Location")
		if loc != "" {
			hop.Location = loc
		}
		hops = append(hops, hop)

		if resp.StatusCode < 300 || resp.StatusCode >= 400 || loc == "" {
			break
		}
		nxt, perr := url.Parse(loc)
		if perr != nil {
			break
		}
		abs := u.ResolveReference(nxt)
		if abs.Scheme != u.Scheme || abs.Host != u.Host {
			// Gate 2: recorded as a fact, never requested.
			hops[len(hops)-1].Error = "redirect out of scope"
			break
		}
		path = abs.RequestURI()
	}

	// Match wire shape: analyzers read the same JSON-decoded records in the
	// worker, and the test inspects the in-memory record. Keep them identical
	// so []httpHop never leaks into a path that asserts []any.
	hopsJSON, jerr := json.Marshal(hops)
	if jerr != nil {
		return nil, fmt.Errorf("http: marshal hops: %w", jerr)
	}
	var hopsAny []any
	if jerr := json.Unmarshal(hopsJSON, &hopsAny); jerr != nil {
		return nil, fmt.Errorf("http: unmarshal hops: %w", jerr)
	}
	return &capture.Record{
		Stage:     "http",
		Artifacts: artifacts,
		Meta:      map[string]any{"hops": hopsAny},
	}, nil

}
