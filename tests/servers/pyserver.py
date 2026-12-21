import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

state = {"hits": 0, "data": {}, "big": []}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        state["hits"] += 1
        if url.path == "/set":
            state["data"].update(q)
            body = {"ok": True}
        elif url.path == "/get":
            body = {"value": state["data"].get(q.get("k"))}
        elif url.path == "/fill":
            n = int(q.get("n", "1000"))
            state["big"] = [{"i": i, "s": "x" * 50} for i in range(n)]
            body = {"ok": len(state["big"])}
        elif url.path == "/stats":
            body = {"pid": os.getpid(), "hits": state["hits"], "keys": len(state["data"]), "big": len(state["big"])}
        else:
            body = {"error": "unknown"}
        out = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


port = int(sys.argv[1]) if len(sys.argv) > 1 else 22200
HTTPServer(("127.0.0.1", port), Handler).serve_forever()
