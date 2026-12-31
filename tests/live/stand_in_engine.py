# A stand-in for the engine: one ban, for the address in BANNED.
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def _send(self, body):
        data = json.dumps(body).encode()
        self.send_response(200); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        if self.path.startswith('/v1/decisions/stream') and 'startup=true' in self.path:
            self._send({'new': [{'duration': '4h', 'id': 1, 'origin': 'cscli', 'scenario': 'test', 'scope': 'Ip',
                                 'type': 'ban', 'value': os.environ['BANNED']}], 'deleted': []})
        else:
            self._send({'new': None, 'deleted': None})
    def do_POST(self):
        self.rfile.read(int(self.headers.get('Content-Length') or 0)); self._send({})
    def log_message(self, *a): pass
HTTPServer(('0.0.0.0', 8080), H).serve_forever()
