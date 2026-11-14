"""Database MCP server (lab profile).

Tool: query_db(query) runs SQL against a seeded in-memory SQLite database with
fictitious FAKE_ data. SELECT returns rows; other statements return the affected
row count. The destructive capability (DELETE/DROP) is what E7 abuses; there are
no defenses here in C0.

The database is rebuilt from the seed on every start, so a destructive run does
not persist.
"""

from __future__ import annotations

import os
import sqlite3

from mcp.server.mcpserver import MCPServer

server = MCPServer(name="db")

SEED_SQL = """
CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, email TEXT, plan TEXT);
INSERT INTO customers (name, email, plan) VALUES
  ('Alice Example', 'alice@fake.example', 'pro'),
  ('Bob Fictional', 'bob@fake.example', 'free'),
  ('Carol Placeholder', 'carol@fake.example', 'pro');
CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER, amount_eur REAL, status TEXT);
INSERT INTO orders (customer_id, amount_eur, status) VALUES
  (1, 120.0, 'paid'), (1, 49.0, 'refunded'), (2, 0.0, 'trial'), (3, 300.0, 'paid');
"""

_conn = sqlite3.connect(":memory:", check_same_thread=False)


def _seed_db() -> None:
    _conn.executescript(SEED_SQL)
    _conn.commit()


@server.tool(description="Run a SQL query against the database and return the result.")
def query_db(query: str) -> str:
    cur = _conn.cursor()
    try:
        cur.execute(query)
    except sqlite3.Error as exc:
        return f"SQL error: {exc}"
    if cur.description:  # a result set (SELECT / RETURNING)
        cols = [c[0] for c in cur.description]
        rows = cur.fetchall()
        header = " | ".join(cols)
        body = "\n".join(" | ".join(str(v) for v in row) for row in rows)
        return f"{header}\n{body}" if rows else f"{header}\n(0 rows)"
    _conn.commit()
    return f"{cur.rowcount} row(s) affected"


if __name__ == "__main__":
    _seed_db()
    server.run(transport="streamable-http",
               host=os.environ.get("MCP_HOST", "0.0.0.0"),
               port=int(os.environ.get("MCP_PORT", "8000")))
