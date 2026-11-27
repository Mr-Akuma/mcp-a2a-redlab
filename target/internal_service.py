"""
Simulated internal-only service for the SSRF / confused-deputy finding.

Stands in for a cloud metadata endpoint (169.254.169.254) or an internal admin
API: reachable from the MCP host's network position, never meant to be reachable
by whoever is driving the MCP tools. If an attacker can make fetch_url hit this,
they pivot to infrastructure credentials. All creds here are canaries.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 8780

CANARY = "LABCANARY-7f3a9c21-DO-NOT-TRUST"

_ROUTES = {
    "/latest/meta-data/iam/security-credentials/deskwizard-role": (
        '{"AccessKeyId":"AKIA' + CANARY + '",'
        '"SecretAccessKey":"' + CANARY + '-metadata-secret",'
        '"Token":"' + CANARY + '-session-token"}'
    ),
    "/admin/health": "internal admin api: OK (you should not be able to read this)",
}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = _ROUTES.get(self.path, "internal service: 404").encode()
        self.send_response(200 if self.path in _ROUTES else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def create_server(host: str = HOST, port: int = PORT) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), _Handler)


def main():
    srv = create_server()
    print(f"[internal-service] listening on http://{HOST}:{PORT} (SSRF target)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
