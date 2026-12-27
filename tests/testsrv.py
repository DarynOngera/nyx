#!/usr/bin/env python3
import argparse
import http.server
import ssl
import sys


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, status, headers=None, body=b""):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if self.path == "/api/me":
            if auth.startswith("Bearer "):
                self._send(200, {"Content-Type": "application/json"},
                           b'{"id": "user-1", "name": "test user"}')
            else:
                self._send(401, {"Content-Type": "application/json"},
                           b'{"error": "unauthorized"}')
        elif self.path == "/api/orders":
            if auth.startswith("Bearer "):
                self._send(200, {"Content-Type": "application/json"},
                           b'{"orders": []}')
            else:
                self._send(401, {"Content-Type": "application/json"},
                           b'{"error": "unauthorized"}')
        elif self.path == "/":
            self._send(200, {
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff",
                "Set-Cookie": "session=abc123; Path=/; HttpOnly",
            }, b"home")
        elif self.path == "/redirect":
            self._send(302, {"Location": "https://evil.example/"})
        else:
            self._send(404)

    def log_message(self, fmt, *args):
        print(f"[srv] {self.address_string()} - {fmt % args}", file=sys.stderr, flush=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    args = p.parse_args()

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print(f"listening on https://127.0.0.1:{args.port}/", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
