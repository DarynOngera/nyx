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
	"nyx/internal/scope"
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
	Failed   bool   `json:"failed,omitempty"`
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
	var hops []httpHop
	var artifacts []string
	for _, p := range requestPaths(in.Scope) {
		chainHops, chainArtifacts, _ := h.follow(ctx, u, p, "anonymous", nil, in,
			h.maxRedirects(), h.maxBody())
		hops = append(hops, chainHops...)
		artifacts = append(artifacts, chainArtifacts...)
	}
	status, notes := requestStatus(hops)
	return h.finishRecord(artifacts, hops, status, notes)
}

func (h HTTP) captureAuthenticated(ctx context.Context, in capture.Input) (*capture.Record, error) {
	u, err := url.Parse(in.Target.Origin)
	if err != nil {
		return nil, err
	}
	maxRedir := h.maxRedirects()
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
	addChain := func(chainHops []httpHop, chainArtifacts []string) {
		hops = append(hops, chainHops...)
		artifacts = append(artifacts, chainArtifacts...)
	}

	// Session pre-check.
	preOK := map[string]bool{}
	for _, id := range in.Identities {
		if excludedPath(id.Check.URL, in.Scope.Exclude) {
			preOK[id.Name] = false
			continue
		}
		if werr := wait(); werr != nil {
			return nil, werr
		}
		chainHops, chainArtifacts, body := h.follow(ctx, u, id.Check.URL, id.Name, id.Header, in,
			maxRedir, maxBody)
		addChain(chainHops, chainArtifacts)
		if !chainOK(chainHops) {
			preOK[id.Name] = false
			continue
		}
		hp := chainHops[len(chainHops)-1]
		okStatus := hp.Status == id.Check.ExpectStatus
		if okStatus && id.Check.ExpectBodyContains != "" {
			okStatus = bytes.Contains(body, []byte(id.Check.ExpectBodyContains))
		}
		preOK[id.Name] = okStatus
	}

	// Paired requests (anonymous + each identity that passed pre-check).
	for _, p := range requestPaths(in.Scope) {
		if werr := wait(); werr != nil {
			return nil, werr
		}
		chainHops, chainArtifacts, _ := h.follow(ctx, u, p, "anonymous", nil, in, maxRedir, maxBody)
		addChain(chainHops, chainArtifacts)

		for _, id := range in.Identities {
			if !preOK[id.Name] {
				continue
			}
			if werr := wait(); werr != nil {
				return nil, werr
			}
			chainHops, chainArtifacts, _ := h.follow(ctx, u, p, id.Name, id.Header, in, maxRedir, maxBody)
			addChain(chainHops, chainArtifacts)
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
		chainHops, chainArtifacts, body := h.follow(ctx, u, id.Check.URL, id.Name, id.Header, in,
			maxRedir, maxBody)
		addChain(chainHops, chainArtifacts)
		if !chainOK(chainHops) {
			postFailed = id.Name
			break
		}
		hp := chainHops[len(chainHops)-1]
		okStatus := hp.Status == id.Check.ExpectStatus
		if okStatus && id.Check.ExpectBodyContains != "" {
			okStatus = bytes.Contains(body, []byte(id.Check.ExpectBodyContains))
		}
		if !okStatus {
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
	var preFailed []string
	for _, id := range in.Identities {
		if !preOK[id.Name] {
			preFailed = append(preFailed, id.Name)
		}
	}
	var status, notes string
	if len(in.Identities) > 0 && !anyPre {
		status = "skipped"
		notes = "session pre-check failed for all identities"
	} else if len(preFailed) > 0 {
		status = "partial"
		notes = "session pre-check failed for " + strings.Join(preFailed, ",")
	} else if postFailed != "" {
		status = "partial"
		notes = "post-check failed for " + postFailed
	}
	if rs, rn := requestStatus(hops); rs == "failed" {
		status, notes = "failed", rn
	} else if rs == "partial" {
		status = "partial"
		if notes == "" {
			notes = rn
		} else {
			notes += "; " + rn
		}
	}
	return h.finishRecord(artifacts, hops, status, notes)
}

func (h HTTP) follow(
	ctx context.Context,
	origin *url.URL,
	startPath, identity string,
	header map[string]string,
	in capture.Input,
	maxRedir int,
	maxBody int64,
) ([]httpHop, []string, []byte) {
	var hops []httpHop
	var artifacts []string
	var lastBody []byte
	reqPath := startPath
	for i := 0; i <= maxRedir; i++ {
		if excludedPath(reqPath, in.Scope.Exclude) {
			break
		}
		hop, body, derr := h.doRequest(ctx, origin, reqPath, identity, header,
			in.Policy, h.timeout(), maxBody, in.Store)
		nextPath := ""
		if derr == nil && hop.Status >= 300 && hop.Status < 400 && hop.Location != "" {
			cur, perr := url.Parse(origin.String() + reqPath)
			if perr != nil {
				hop.Error = "redirect invalid"
			} else if nxt, perr := cur.Parse(hop.Location); perr != nil {
				hop.Error = "redirect invalid"
			} else if nxt.Scheme != origin.Scheme || nxt.Host != origin.Host {
				hop.Error = "redirect out of scope"
			} else if excludedPath(nxt.RequestURI(), in.Scope.Exclude) {
				hop.Error = "redirect excluded"
			} else {
				nextPath = nxt.RequestURI()
			}
		}
		hops = append(hops, hop)
		if hop.Artifact != "" {
			artifacts = append(artifacts, hop.Artifact)
		}
		if derr != nil {
			lastBody = nil
			break
		}
		lastBody = body
		if nextPath == "" {
			break
		}
		reqPath = nextPath
	}
	return hops, artifacts, lastBody
}

func chainOK(hops []httpHop) bool {
	if len(hops) == 0 {
		return false
	}
	last := hops[len(hops)-1]
	return last.Error == "" && last.Artifact != ""
}

func requestPaths(sc *scope.Scope) []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if p == "" || seen[p] || isTemplatedPath(p) || excludedPath(p, sc.Exclude) {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	add("/")
	for _, p := range sc.Paths {
		add(p)
	}
	return out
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
		hop.Failed = true
		return hop, nil, fmt.Errorf("http: no policy")
	}

	dialer := policy.Dialer()
	dialer.Timeout = timeout
	conn, err := dialer.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		hop.Error = "dial: " + err.Error()
		hop.Failed = true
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
		hop.Failed = true
		return hop, nil, herr
	}
	defer tconn.Close()

	// Credentials refused over TLS < 1.2 even on loopback.
	if identity != "anonymous" {
		st := tconn.ConnectionState()
		if st.Version < tls.VersionTLS12 {
			hop.Error = fmt.Sprintf("credentials refused: tls 0x%04x < 1.2", st.Version)
			hop.Failed = true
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
		hop.Failed = true
		return hop, nil, werr
	}

	var raw bytes.Buffer
	tee := io.TeeReader(tconn, &raw)
	resp, rerr := http.ReadResponse(bufio.NewReader(tee), nil)
	if rerr != nil {
		hop.Error = "read: " + rerr.Error()
		hop.Failed = true
		return hop, nil, rerr
	}
	body, berr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	cerr := resp.Body.Close()
	if berr != nil {
		hop.Error = "read body: " + berr.Error()
		hop.Failed = true
		return hop, nil, berr
	}
	if cerr != nil {
		hop.Error = "close body: " + cerr.Error()
		hop.Failed = true
		return hop, nil, cerr
	}

	if loc := resp.Header.Get("Location"); loc != "" {
		hop.Location = loc
	}

	sha, serr := store.Write(raw.Bytes())
	if serr != nil {
		hop.Error = "store: " + serr.Error()
		hop.Failed = true
		return hop, body, serr
	}
	hop.Status = resp.StatusCode
	hop.Artifact = sha
	return hop, body, nil
}

func requestStatus(hops []httpHop) (string, string) {
	total, failed := len(hops), 0
	for _, h := range hops {
		if h.Failed {
			failed++
		}
	}
	if total > 0 && failed == total {
		return "failed", fmt.Sprintf("all %d HTTP request(s) failed", total)
	}
	if failed > 0 {
		return "partial", fmt.Sprintf("%d of %d HTTP request(s) failed", failed, total)
	}
	return "", ""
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

func (h HTTP) maxRedirects() int {
	if h.MaxRedirects > 0 {
		return h.MaxRedirects
	}
	return 5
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

func excludedPath(reqPath string, globs []string) bool {
	if len(globs) == 0 {
		return false
	}
	candidates := []string{reqPath}
	if u, err := url.ParseRequestURI(reqPath); err == nil {
		decoded := u.Path
		escaped := u.EscapedPath()
		query := u.RawQuery
		add := func(p string) {
			candidates = append(candidates, p)
			if p != "" && !strings.HasPrefix(p, "/") {
				p = "/" + p
				candidates = append(candidates, p)
			}
			if query != "" {
				candidates = append(candidates, p+"?"+query)
			}
		}
		add(decoded)
		add(escaped)
		if decoded != "" {
			add(path.Clean(decoded))
		}
	}
	if dec, err := url.PathUnescape(reqPath); err == nil && dec != reqPath {
		candidates = append(candidates, dec)
	}
	for _, g := range globs {
		for _, c := range candidates {
			if wildcardMatch(g, c) {
				return true
			}
		}
	}
	return false
}

func wildcardMatch(pattern, s string) bool {
	pi, si := 0, 0
	star, match := -1, 0
	for si < len(s) {
		switch {
		case pi < len(pattern) && pattern[pi] == s[si]:
			pi++
			si++
		case pi < len(pattern) && pattern[pi] == '*':
			star = pi
			match = si
			pi++
		case star != -1:
			pi = star + 1
			match++
			si = match
		default:
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}
