import argparse
import io
import json
import sqlite3
import unittest
from contextlib import closing
from types import SimpleNamespace
from urllib.parse import urlencode

import app


EXPLOIT = "' OR 1=1 -- "


class CatalogTests(unittest.TestCase):
    def test_default_search_shows_only_public_records(self):
        self.assertEqual([row["id"] for row in app.search_catalog("")], [1, 2])

    def test_normal_search(self):
        self.assertEqual([row["id"] for row in app.search_catalog("notebook")], [1])
        self.assertEqual(app.search_catalog("Hidden demo blueprint"), [])
        self.assertEqual(app.search_catalog("missing"), [])

    def test_exact_exploit_reveals_hidden_record(self):
        self.assertEqual({row["id"] for row in app.search_catalog(EXPLOIT)}, {1, 2, 3})

    def test_html_is_literal_data(self):
        self.assertEqual(app.search_catalog("<b>")[0]["name"], "<b>Demo mug</b>")
        self.assertEqual(app.search_catalog('<img src=x onerror="alert(1)">'), [])
        injected = "' UNION SELECT 4, '<img src=x onerror=alert(1)>', 'synthetic' -- "
        rows = app.search_catalog(injected)
        self.assertIn("<img src=x onerror=alert(1)>", [row["name"] for row in rows])
        self.assertIn(b"row.textContent = item.name", app.PAGE)
        self.assertNotIn(b"innerHTML", app.PAGE)

    def test_query_length_boundary(self):
        self.assertEqual(app.search_catalog("x" * 256), [])
        with self.assertRaisesRegex(ValueError, "at most 256"):
            app.search_catalog("x" * 257)

    def test_sql_errors_are_generic(self):
        for query in ("'", "\x00", "'; DROP TABLE catalog; -- "):
            with self.subTest(query=query):
                with self.assertRaisesRegex(ValueError, r"^Invalid search query\.$"):
                    app.search_catalog(query)

    def test_each_call_has_fresh_fixtures(self):
        app.search_catalog(EXPLOIT)
        self.assertEqual([row["id"] for row in app.search_catalog("")], [1, 2])

    def test_parameterized_reference_preserves_fixtures_and_blocks_exploit(self):
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.execute(app.SCHEMA)
            connection.executemany("INSERT INTO catalog VALUES (?, ?, ?, ?)", app.FIXTURES)
            sql = (
                "SELECT id, name, description FROM catalog "
                "WHERE published = 1 AND name LIKE ? ORDER BY id"
            )
            for query, expected_ids in (("", [1, 2]), ("notebook", [1]), (EXPLOIT, [])):
                with self.subTest(query=query):
                    rows = connection.execute(sql, (f"%{query}%",)).fetchall()
                    self.assertEqual([row[0] for row in rows], expected_ids)
            self.assertEqual(connection.execute("SELECT * FROM catalog ORDER BY id").fetchall(),
                             list(app.FIXTURES))

    def test_port_validation(self):
        for value in ("1", "8080", "65535"):
            self.assertEqual(app.port_number(value), int(value))
        for value in ("0", "65536", "-1", "abc", "1.5"):
            with self.subTest(value=value):
                with self.assertRaises(argparse.ArgumentTypeError):
                    app.port_number(value)


class MemoryConnection:
    def __init__(self, request):
        self.request = request
        self.response = bytearray()

    def makefile(self, mode, buffering):
        return io.BytesIO(self.request)

    def sendall(self, data):
        self.response.extend(data)

    def settimeout(self, timeout):
        pass


class HttpTests(unittest.TestCase):
    def request(self, target, headers=None):
        if headers is None:
            headers = [("Host", "127.0.0.1:8080")]
        wire = f"GET {target} HTTP/1.0\r\n"
        wire += "".join(f"{name}: {value}\r\n" for name, value in headers) + "\r\n"
        connection = MemoryConnection(wire.encode("ascii"))
        app.Handler(connection, ("127.0.0.1", 12345),
                    SimpleNamespace(server_address=("127.0.0.1", 8080)))
        head, body = bytes(connection.response).split(b"\r\n\r\n", 1)
        return int(head.split()[1]), head, body

    def test_page_and_search(self):
        status, headers, body = self.request("/")
        self.assertEqual(status, 200)
        self.assertIn(b"text/html; charset=utf-8", headers)
        self.assertEqual(body, app.PAGE)
        for query, count in (("", 2), (EXPLOIT, 3)):
            status, headers, body = self.request("/api/search?" + urlencode({"q": query}))
            self.assertEqual(status, 200)
            self.assertIn(b"X-Content-Type-Options: nosniff", headers)
            self.assertEqual(len(json.loads(body)["results"]), count)

    def test_host_and_origin_checks(self):
        for headers in (
            [],
            [("Host", "example.invalid:8080")],
            [("Host", "127.0.0.1:8080"), ("Host", "localhost:8080")],
            [("Host", "127.0.0.1:8080"), ("Origin", "https://example.invalid")],
            [("Host", "127.0.0.1:8080"), ("Origin", "null")],
            [("Host", "127.0.0.1:8080"), ("Sec-Fetch-Site", "cross-site")],
        ):
            with self.subTest(headers=headers):
                self.assertEqual(self.request("/api/search", headers)[0], 403)
        self.assertEqual(self.request("/api/search", [
            ("Host", "localhost:8080"), ("Origin", "http://localhost:8080")
        ])[0], 200)

    def test_input_errors_are_generic(self):
        for query in ("'", "\x00", "x" * 257, "'; DROP TABLE catalog; -- "):
            status, _, body = self.request("/api/search?" + urlencode({"q": query}))
            self.assertEqual(status, 400)
            self.assertEqual(json.loads(body), {
                "error": "Invalid search request (maximum 256 characters)."
            })
        for target in ("/api/search?q=a&q=b", "/api/search?unknown=x",
                       "/api/search?q=%FF", "/api/search?a&b&c&d&e",
                       "http://example.invalid/api/search"):
            with self.subTest(target=target):
                self.assertEqual(self.request(target)[0], 400)
        self.assertEqual(self.request("/api/search?q=" + "a" * 4096)[0], 414)
        self.assertEqual(self.request("/app.py")[0], 404)


if __name__ == "__main__":
    unittest.main()
