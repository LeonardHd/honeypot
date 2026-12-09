import argparse
import json
import sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


SCHEMA = """
CREATE TABLE catalog (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    published INTEGER NOT NULL CHECK (published IN (0, 1))
)
"""
FIXTURES = (
    (1, "Paper notebook", "Synthetic public stationery item.", 1),
    (2, "<b>Demo mug</b>", "Synthetic public item; its markup is literal text.", 1),
    (3, "Hidden demo blueprint", "Synthetic hidden record, not a real secret.", 0),
)

PAGE = b"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SQL injection teaching demo</title>
<style>
body { background: white; color: #202020; font: 18px/1.5 system-ui, sans-serif;
       max-width: 46rem; margin: 3rem auto; padding: 0 1rem; }
input, button { font: inherit; padding: .5rem; box-sizing: border-box; }
input { width: 100%; margin: .4rem 0; }
button { cursor: pointer; }
li { margin: 1rem 0; overflow-wrap: anywhere; }
.warning { border-left: 4px solid #9a5700; padding-left: 1rem; }
</style>
<h1>Catalog search</h1>
<p class="warning"><strong>Intentionally vulnerable local teaching demo.</strong>
Synthetic data only. Do not deploy or expose this server. This is not a sandbox
or an authentication system.</p>
<p>Normal searches show two public items. SQL injection can reveal a third,
hidden synthetic item. Markup in item names is displayed as literal text.</p>
<form id="search">
  <label for="query">Search catalog (up to 256 characters)</label>
  <input id="query" name="q" maxlength="256" autocomplete="off">
  <button type="submit">Search</button>
</form>
<p id="status" role="status" aria-live="polite"></p>
<ul id="results"></ul>
<script>
const form = document.getElementById('search');
const input = document.getElementById('query');
const status = document.getElementById('status');
const results = document.getElementById('results');
async function search() {
  results.replaceChildren();
  status.textContent = 'Searching...';
  try {
    const response = await fetch('/api/search?' + new URLSearchParams({q: input.value}));
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Search failed.');
    results.replaceChildren();
    for (const item of data.results) {
      const row = document.createElement('li');
      row.textContent = item.name + ' - ' + item.description;
      results.appendChild(row);
    }
    status.textContent = data.results.length + ' records';
  } catch (error) {
    status.textContent = error.message || 'Search failed.';
  }
}
form.addEventListener('submit', event => { event.preventDefault(); search(); });
search();
</script>
</html>
"""


def search_catalog(query: str) -> list:
    if len(query) > 256:
        raise ValueError("Query must be at most 256 characters.")
    with closing(sqlite3.connect(":memory:")) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute(SCHEMA)
        connection.executemany("INSERT INTO catalog VALUES (?, ?, ?, ?)", FIXTURES)
        connection.set_progress_handler(lambda: 1, 10000)
        # Deliberate teaching vulnerability: untrusted input becomes SQL syntax.
        sql = (
            "SELECT id, name, description FROM catalog "
            f"WHERE published = 1 AND name LIKE '%{query}%' ORDER BY id"
        )
        try:
            return [dict(row) for row in connection.execute(sql).fetchmany(20)]
        except (sqlite3.Error, sqlite3.Warning, ValueError):
            raise ValueError("Invalid search query.") from None


class Handler(BaseHTTPRequestHandler):
    server_version = "CatalogDemo"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, format, *args):
        # Do not log request paths or user-controlled search input.
        pass

    def respond(self, status, payload, content_type="application/json; charset=utf-8"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        port = self.server.server_address[1]
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        origins = {f"http://{host}" for host in hosts}
        host_headers = self.headers.get_all("Host", [])
        origin_headers = self.headers.get_all("Origin", [])
        if len(host_headers) != 1 or host_headers[0] not in hosts:
            self.respond(403, {"error": "Host not allowed."})
            return
        if origin_headers and (len(origin_headers) != 1 or origin_headers[0] not in origins):
            self.respond(403, {"error": "Origin not allowed."})
            return
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            self.respond(403, {"error": "Cross-site request not allowed."})
            return
        if len(self.path) > 4096:
            self.respond(414, {"error": "Request URL too long."})
            return
        try:
            target = urlsplit(self.path)
            if target.scheme or target.netloc or target.fragment:
                raise ValueError("Invalid request target.")
            if target.path == "/":
                self.respond(200, PAGE, "text/html; charset=utf-8")
            elif target.path == "/api/search":
                params = parse_qs(target.query, keep_blank_values=True,
                                  errors="strict", max_num_fields=4)
                if set(params) - {"q"} or len(params.get("q", [])) > 1:
                    raise ValueError("Invalid query parameters.")
                self.respond(200, {"results": search_catalog(params.get("q", [""])[0])})
            else:
                self.respond(404, {"error": "Not found."})
        except ValueError:
            self.respond(400, {"error": "Invalid search request (maximum 256 characters)."})


def port_number(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("Port must be an integer from 1 to 65535.") from None
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("Port must be an integer from 1 to 65535.")
    return port


def main():
    parser = argparse.ArgumentParser(description="Intentionally vulnerable local SQL injection demo.")
    parser.add_argument("--port", type=port_number, default=8080)
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        print(f"Synthetic SQL injection demo: http://127.0.0.1:{args.port}")
        print("Intentionally vulnerable. Do not deploy. Ctrl-C to stop.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
