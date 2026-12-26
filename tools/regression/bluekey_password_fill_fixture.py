#!/usr/bin/env python3
"""Serve one local HTTPS sign-in form and recognize only the synthetic test Login."""

import argparse
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import ssl
from urllib.parse import parse_qs


USERNAME = "bluekey-autofill-fixture"
PASSWORD = "BlueKey-local-fixture-only-2026"
FORM = b"""<!doctype html>
<meta charset="utf-8">
<title>BlueKey password fill test</title>
<h1>BlueKey password fill test</h1>
<form method="post" action="/confirm">
  <label>Username <input name="username" autocomplete="username"></label>
  <label>Password <input name="password" type="password" autocomplete="current-password"></label>
  <button>Check filled credential</button>
</form>
"""


class Handler(BaseHTTPRequestHandler):
    def page(self, status, contents):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(contents)))
        self.end_headers()
        self.wfile.write(contents)

    def do_GET(self):
        if self.path == "/":
            self.page(200, FORM)
        else:
            self.send_error(404)

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400)
            return
        if self.path != "/confirm" or not 0 < length < 2048:
            self.send_error(400)
            return
        try:
            form = parse_qs(self.rfile.read(length).decode(), max_num_fields=2)
        except ValueError:
            self.send_error(400)
            return
        valid = hmac.compare_digest(form.get("username", [""])[0].encode(), USERNAME.encode())
        valid &= hmac.compare_digest(form.get("password", [""])[0].encode(), PASSWORD.encode())
        self.page(200 if valid else 400, b"<p>Fixture matched.</p>" if valid else b"<p>Fixture did not match.</p>")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--port", type=int, default=19443)
    args = parser.parse_args()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)
    with HTTPServer(("127.0.0.1", args.port), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
