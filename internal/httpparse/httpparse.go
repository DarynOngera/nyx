// Package httpparse parses raw HTTP/1.1 response bytes. It imports net/http,
// which is why analyzers must not import it directly: analyzers import this
// package instead, and this package is not under internal/rules/analyzer/.
package httpparse

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/http"
)

type Cookie struct {
	Name     string
	Value    string
	Path     string
	Domain   string
	Secure   bool
	HttpOnly bool
	SameSite string // "unset" | "lax" | "strict" | "none" | "unknown"
}

type Response struct {
	Status  int
	Headers map[string][]string
	Cookies []Cookie
	Body    []byte
}

// ParseResponse parses raw HTTP/1.1 bytes. It performs no I/O.
func ParseResponse(raw []byte) (*Response, error) {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err != nil {
		return nil, fmt.Errorf("httpparse: %w", err)
	}
	body := make([]byte, 0)
	if resp.Body != nil {
		buf := new(bytes.Buffer)
		if _, err := buf.ReadFrom(resp.Body); err != nil {
			cerr := resp.Body.Close()
			return nil, fmt.Errorf("httpparse: body: %w", errors.Join(err, cerr))
		}
		if err := resp.Body.Close(); err != nil {
			return nil, fmt.Errorf("httpparse: close body: %w", err)
		}
		body = buf.Bytes()
	}

	var cookies []Cookie
	for _, c := range resp.Cookies() {
		cookies = append(cookies, Cookie{
			Name:     c.Name,
			Value:    c.Value,
			Path:     c.Path,
			Domain:   c.Domain,
			Secure:   c.Secure,
			HttpOnly: c.HttpOnly,
			SameSite: sameSiteName(c.SameSite),
		})
	}

	// Preserve original header order by re-reading from raw is out of scope
	// (design §2.5). Headers map is canonicalized by net/http.
	hdrs := map[string][]string{}
	for k, vs := range resp.Header {
		cp := make([]string, len(vs))
		copy(cp, vs)
		hdrs[k] = cp
	}

	return &Response{
		Status:  resp.StatusCode,
		Headers: hdrs,
		Cookies: cookies,
		Body:    body,
	}, nil
}

func sameSiteName(s http.SameSite) string {
	switch s {
	case 0:
		return "unset"
	case http.SameSiteDefaultMode:
		return "unknown"
	case http.SameSiteLaxMode:
		return "lax"
	case http.SameSiteStrictMode:
		return "strict"
	case http.SameSiteNoneMode:
		return "none"
	}
	return "unknown"
}
