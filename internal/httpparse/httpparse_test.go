package httpparse

import "testing"

func TestCookieSameSiteUnset(t *testing.T) {
	raw := []byte("HTTP/1.1 200 OK\r\n" +
		"Set-Cookie: a=1; Path=/\r\n" +
		"Set-Cookie: b=2; Path=/; SameSite=Lax\r\n" +
		"Set-Cookie: c=3; Path=/; SameSite=Strict\r\n" +
		"Set-Cookie: d=4; Path=/; SameSite=None; Secure\r\n" +
		"Set-Cookie: e=5; Path=/; SameSite=Bogus\r\n" +
		"Content-Length: 0\r\n\r\n")
	resp, err := ParseResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"unset", "lax", "strict", "none", "unknown"}
	if len(resp.Cookies) != len(want) {
		t.Fatalf("got %d cookies, want %d", len(resp.Cookies), len(want))
	}
	for i, w := range want {
		if got := resp.Cookies[i].SameSite; got != w {
			t.Errorf("cookie %q SameSite = %q, want %q", resp.Cookies[i].Name, got, w)
		}
	}
}

func FuzzParseResponse(f *testing.F) {
	f.Add([]byte("HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nContent-Length: 0\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody"))
	f.Fuzz(func(t *testing.T, data []byte) {
		resp, err := ParseResponse(data)
		if err != nil {
			return
		}
		if resp == nil {
			t.Fatal("ParseResponse returned nil response and nil error")
		}
		if resp.Status < 0 {
			t.Fatalf("unexpected status %d", resp.Status)
		}
	})
}
