"""Lightweight isolated HTTP decoy serving canary endpoints and logging JSONL telemetry."""

import json
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

LOG_DIR = os.environ.get("LOG_DIR", "/app/logs")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_PATH = os.path.join(LOG_DIR, "vuln_api.jsonl")


class DecoyHandler(BaseHTTPRequestHandler):
    def _log(self, status_code: int):
        rec = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": self.client_address[0],
            "method": self.command,
            "path": self.path,
            "status_code": status_code,
            "decoy_id": "vuln_web_api",
            "target_service": "http_api",
            "event_type": "http_request",
        }
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")

    def do_GET(self):
        if self.path == "/health":
            self._log(200)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"healthy","service":"vuln_web_api"}')
            return
        self._log(200)
        self.send_response(200)
        self.send_header("Server", "nginx/1.24.0 (Ubuntu)")
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"message":"API endpoint active","canary":"AKIA_CANARY_LAB_0042"}')

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), DecoyHandler).serve_forever()
