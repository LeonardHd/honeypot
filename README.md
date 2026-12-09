# Local SQL Injection Demo

An intentionally vulnerable, synthetic catalog search for local teaching. Python
3.9+ standard library only, with SQLite available. No dependencies, credentials,
authentication, external services, or real secrets. Do not deploy this application.

## Run

```sh
PYTHONDONTWRITEBYTECODE=1 python3 app.py
```

Open http://127.0.0.1:8080. The white search page loads the public catalog by
default. Stop with Ctrl-C. Optional: `python3 app.py --port 8081` (1-65535).
The bind address is fixed at `127.0.0.1`; there is no host option.

## Demonstrate

Normal search returns **2 public records**, IDs 1 and 2:

```sh
curl --get --data-urlencode 'q=' http://127.0.0.1:8080/api/search
```

The exact exploit payload is `' OR 1=1 -- ` (including a trailing space).
It returns **3 records**, IDs 1, 2, and 3, including the hidden synthetic item:

```sh
curl --get --data-urlencode "q=' OR 1=1 -- " http://127.0.0.1:8080/api/search
```

The vulnerable query is built by direct interpolation:

```python
sql = (
    "SELECT id, name, description FROM catalog "
    f"WHERE published = 1 AND name LIKE '%{query}%' ORDER BY id"
)
```

The payload closes the string literal, adds an always-true `OR 1=1` condition,
and comments out the remaining SQL. Thus the `published = 1` filter is bypassed.
This is the single deliberate vulnerability; the hidden row is only a fixture,
not evidence of an authentication boundary or real private data.

Names and descriptions render with `textContent`, never as HTML. The public mug
name contains literal `<b>` tags to make this visible. SQL errors produce generic
messages without SQL text or database exceptions.

## Secure Replacement

In `search_catalog`, replace the `sql` assignment and its following `try`/`except`
block with the following. Leave the schema, fixtures, and connection setup unchanged:

```python
sql = (
    "SELECT id, name, description FROM catalog "
    "WHERE published = 1 AND name LIKE ? ORDER BY id"
)
try:
    return [dict(row) for row in connection.execute(sql, (f"%{query}%",)).fetchmany(20)]
except (sqlite3.Error, sqlite3.Warning, ValueError):
    raise ValueError("Invalid search query.") from None
```

Binding the pattern as a parameter keeps input out of SQL syntax. Empty search
still returns 2 records; the exact exploit becomes a literal search and returns
0. SQL `LIKE` wildcards (`%`, `_`) still work, but cannot bypass publication filtering.
The test suite includes this tiny parameterized reference against unchanged fixtures;
the runnable application intentionally remains vulnerable.

## Tests

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

Tests cover normal search, the exact exploit, literal HTML data, length and SQL
error handling, HTTP routing and header checks, port validation, and the parameterized reference. They do not
require a listening socket or leave a server running. The UI assertions are not
a browser execution test.

## Limits

Every search creates, seeds, and closes a fresh in-memory SQLite database. The
application has no persistent database, subprocesses, or arbitrary file serving.
Queries are limited to 256 characters, results to 20 rows, and SQLite work is
interrupted at a 10,000-VM-instruction progress callback. HTTP URLs have a length
limit and connections have a timeout. These are basic limits, not comprehensive
CPU, memory, or concurrency isolation.

Host and Origin checks accept only the local server names and port; cross-site
browser fetches are rejected when identified by Fetch Metadata. These checks and
the loopback bind reduce accidental exposure, but **do not make a sandbox**.
See [SECURITY.md](SECURITY.md). Do not use tunnels, proxies, port forwarding,
shared hosts, or a public deployment for this demo.
