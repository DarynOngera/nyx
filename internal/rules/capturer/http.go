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
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"

	"nyx/internal/capture"
	"nyx/internal/netbound"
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
	Identity string `json:"identity"`
	Status   int    `json:"status"`
	Location string `json:"location,omitempty"`
	Artifact string `json:"artifact,omitempty"`
	Error    string `json:"error,omitempty"`
}

func (h HTTP) Capture(ctx context.Context, in capture.Input) (*capture.Record, error) {
	if in.Target.Origin == "" {
		return nil, fmt.Errorf("http: no origin")
	}
	if len(in.Identities) > 0 {
		return h.captureAuthenticated(ctx, in)
	}
	return h.captureCrawl(ctx, in)
}

func (h HTTP) captureCrawl(ctx context.Context, in capture.Input) (*capture.Record, error) {
	u, err := url.Parse(in.Target.Origin)
	if err != nil {
		return nil, err
	}
	timeout := h.timeout()
	maxRedir := h.MaxRedirects
	if maxRedir == 0 {
		maxRedir = 5
	}
	maxBody := h.maxBody()

	var hops []httpHop
	var artifacts []string
	reqPath := "/"

	for i := 0; i <= maxRedir; i++ {
		hop, _, derr := h.doRequest(ctx, u, reqPath, "anonymous", nil,
			in.Policy, timeout, maxBody, in.Store)
		hops = append(hops, hop)
		if derr != nil {
			break
		}
		artifacts = append(artifacts, hop.Artifact)

		if hop.Status < 300 || hop.Status >= 400 || hop.Location == "" {
			break
		}
		if hop.Error == "redirect out of scope" {
			break
		}
		nxt, perr := url.Parse(hop.Location)
		if perr != nil {
			break
		}
		abs := u.ResolveReference(nxt)
		reqPath = abs.RequestURI()
	}

	return h.finishRecord(artifacts, hops, "", "")
}

func (h HTTP) captureAuthenticated(ctx context.Context, in capture.Input) (*capture.Record, error) {
	u, err := url.Parse(in.Target.Origin)
	if err != nil {
		return nil, err
	}
	timeout := h.timeout()
	maxBody := h.maxBody()

	var throttle <-chan time.Time
	if in.RatePerMinute > 0 {
		t := time.NewTicker(time.Minute / time.Duration(in.RatePerMinute))
		defer t.Stop()
		throttle = t.C
	}
	wait := func() error {
		if throttle == nil {
			return nil
		}
		select {
		case <-throttle:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	var hops []httpHop
	var artifacts []string
	addHop := func(hp httpHop, derr error) {
		hops = append(hops, hp)
		if derr == nil && hp.Artifact != "" {
			artifacts = append(artifacts, hp.Artifact)
		}
	}

	// Session pre-check.
	preOK := map[string]bool{}
	for _, id := range in.Identities {
		if werr := wait(); werr != nil {
			return nil, werr
		}
		hp, body, derr := h.doRequest(ctx, u, id.Check.URL, id.Name, id.Header,
			in.Policy, timeout, maxBody, in.Store)
		addHop(hp, derr)
		if derr != nil {
			preOK[id.Name] = false
			continue
		}
		ok := hp.Status == id.Check.ExpectStatus
		if ok && id.Check.ExpectBodyContains != "" {
			ok = bytes.Contains(body, []byte(id.Check.ExpectBodyContains))
		}
		preOK[id.Name] = ok
	}

	// Paired requests (anonymous + each identity that passed pre-check).
	for _, p := range in.Scope.Paths {
		if excludedPath(p, in.Scope.Exclude) || isTemplatedPath(p) {
			continue
		}
		if werr := wait(); werr != nil {
			return nil, werr
		}
		hp, _, derr := h.doRequest(ctx, u, p, "anonymous", nil,
			in.Policy, timeout, maxBody, in.Store)
		addHop(hp, derr)

		for _, id := range in.Identities {
			if !preOK[id.Name] {
				continue
			}
			if werr := wait(); werr != nil {
				return nil, werr
			}
			hp, _, derr := h.doRequest(ctx, u, p, id.Name, id.Header,
				in.Policy, timeout, maxBody, in.Store)
			addHop(hp, derr)
		}
	}

	// Session post-check.
	postFailed := ""
	for _, id := range in.Identities {
		if !preOK[id.Name] {
			continue
		}
		if werr := wait(); werr != nil {
			return nil, werr
		}
		hp, body, derr := h.doRequest(ctx, u, id.Check.URL, id.Name, id.Header,
			in.Policy, timeout, maxBody, in.Store)
		addHop(hp, derr)
		if derr != nil {
			postFailed = id.Name
			break
		}
		ok := hp.Status == id.Check.ExpectStatus
		if ok && id.Check.ExpectBodyContains != "" {
			ok = bytes.Contains(body, []byte(id.Check.ExpectBodyContains))
		}
		if !ok {
			postFailed = id.Name
			break
		}
	}

	// Status mapping per design §3.3.
	anyPre := false
	for _, ok := range preOK {
		if ok {
			anyPre = true
			break
		}
	}
	var status, notes string
	if len(in.Identities) > 0 && !anyPre {
		status = "skipped"
		notes = "session pre-check failed for all identities"
	} else if postFailed != "" {
		status = "partial"
		notes = "post-check failed for " + postFailed
	}
	return h.finishRecord(artifacts, hops, status, notes)
}

func (h HTTP) doRequest(
	ctx context.Context,
	u *url.URL,
	reqPath, identity string,
	header map[string]string,
	policy *netbound.Policy,
	timeout time.Duration,
	maxBody int64,
	store interface{ Write([]byte) (string, error) },
) (httpHop, []byte, error) {
	hop := httpHop{URL: u.Scheme + "://" + u.Host + reqPath, Method: "GET", Identity: identity}

	if policy == nil {
		hop.Error = "no policy"
		return hop, nil, fmt.Errorf("http: no policy")
	}

	dialer := policy.Dialer()
	dialer.Timeout = timeout
	conn, err := dialer.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		hop.Error = "dial: " + err.Error()
		return hop, nil, err
	}

	// Verification rules:
	//  - anonymous: skip verify (we describe the cert, don't refuse it)
	//  - authenticated on loopback (lab exception): skip verify
	//  - authenticated elsewhere: verify (refuse if it fails)
	host := u.Hostname()
	isLoopback := isLiteralLoopbackHost(host)
	skipVerify := true
	if identity != "anonymous" && !isLoopback {
		skipVerify = false
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS10,
		ServerName:         u.Hostname(),
		InsecureSkipVerify: skipVerify,
		NextProtos:         []string{"http/1.1"},
	}
	tconn := tls.Client(conn, tlsCfg)
	if herr := tconn.HandshakeContext(ctx); herr != nil {
		conn.Close()
		hop.Error = "tls: " + herr.Error()
		return hop, nil, herr
	}
	defer tconn.Close()

	// Credentials refused over TLS < 1.2 even on loopback.
	if identity != "anonymous" {
		st := tconn.ConnectionState()
		if st.Version < tls.VersionTLS12 {
			hop.Error = fmt.Sprintf("credentials refused: tls 0x%04x < 1.2", st.Version)
			return hop, nil, fmt.Errorf("http: %s", hop.Error)
		}
	}

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", reqPath)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	fmt.Fprintf(&reqBuf, "User-Agent: nyx/0.4.0-dev\r\n")
	fmt.Fprintf(&reqBuf, "Accept: */*\r\n")
	fmt.Fprintf(&reqBuf, "Accept-Encoding: identity\r\n")
	for k, v := range header {
		fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
	}
	fmt.Fprintf(&reqBuf, "Connection: close\r\n\r\n")

	if _, werr := tconn.Write(reqBuf.Bytes()); werr != nil {
		hop.Error = "write: " + werr.Error()
		return hop, nil, werr
	}

	var raw bytes.Buffer
	tee := io.TeeReader(tconn, &raw)
	resp, rerr := http.ReadResponse(bufio.NewReader(tee), nil)
	if rerr != nil {
		hop.Error = "read: " + rerr.Error()
		return hop, nil, rerr
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	resp.Body.Close()

	// Cross-origin redirect: record as a fact, never follow.
	if loc := resp.Header.Get("Location"); loc != "" {
		hop.Location = loc
		if nxt, perr := url.Parse(loc); perr == nil {
			abs := u.ResolveReference(nxt)
			if abs.Scheme != u.Scheme || abs.Host != u.Host {
				hop.Error = "redirect out of scope"
			}
		}
	}

	sha, serr := store.Write(raw.Bytes())
	if serr != nil {
		hop.Error = "store: " + serr.Error()
		return hop, body, serr
	}
	hop.Status = resp.StatusCode
	hop.Artifact = sha
	return hop, body, nil
}

func (h HTTP) finishRecord(artifacts []string, hops []httpHop, status, notes string) (*capture.Record, error) {
	// Match wire shape (analyzers read JSON-decoded records).
	hopsJSON, err := json.Marshal(hops)
	if err != nil {
		return nil, fmt.Errorf("http: marshal hops: %w", err)
	}
	var hopsAny []any
	if err := json.Unmarshal(hopsJSON, &hopsAny); err != nil {
		return nil, fmt.Errorf("http: unmarshal hops: %w", err)
	}
	return &capture.Record{
		Stage:     "http",
		Status:    status,
		Artifacts: artifacts,
		Notes:     notes,
		Meta:      map[string]any{"hops": hopsAny},
	}, nil
}

func (h HTTP) timeout() time.Duration {
	if h.Timeout > 0 {
		return h.Timeout
	}
	return 10 * time.Second
}

func (h HTTP) maxBody() int64 {
	if h.MaxBodyBytes > 0 {
		return h.MaxBodyBytes
	}
	return 2 * 1024 * 1024
}

func isTemplatedPath(p string) bool {
	return strings.Contains(p, "{") || strings.Contains(p, "}")
}

func isLiteralLoopbackHost(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func excludedPath(p string, globs []string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, p); ok {
			return true
		}
	}
	return false
}
