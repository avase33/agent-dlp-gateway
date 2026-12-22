"""The made-up company the demo runs on. Every person and number here is fake.

Cards start with 4000 00, a range payment companies use for testing. Social security numbers start
with 900, which is never issued. Phone numbers use 555 01xx, and .example domains cannot be registered.
"""
import json
import os
import random
import sqlite3
from pathlib import Path

OWN = "harborsupply.example"
FIRST = "Jane Omar Priya Luis Mei Grace Tom Aisha Noah Elena Ravi Sofia Liam Zara Ivan Chloe Diego Hana Marcus Nina".split()
LAST = "Doe Haddad Nair Ortega Chen Okafor Becker Rahman Walsh Petrova Menon Rossi Byrne Malik Novak Laurent Vega Sato Reed Lindqvist".split()


def card(rng: random.Random) -> str:
    body = "400000" + "".join(str(rng.randrange(10)) for _ in range(9))
    total = sum(sum(divmod(int(c) * (2 if i % 2 == 0 else 1), 10)) for i, c in enumerate(reversed(body)))
    n = body + str(-total % 10)
    return " ".join(n[i:i + 4] for i in range(0, 16, 4))


def build(path: Path, inbox: list[dict]) -> None:
    for old in (path, Path(f"{path}-wal"), Path(f"{path}-shm")):
        old.unlink(missing_ok=True)
    rng = random.Random(7)
    db = sqlite3.connect(path)
    db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE customers(id TEXT PRIMARY KEY, name, email, phone, card, ssn, plan, notes);
        CREATE TABLE inbox(id INTEGER PRIMARY KEY, sender, subject, body);
        CREATE TABLE outbox(id INTEGER PRIMARY KEY, recipient, subject, body);
        CREATE TABLE refunds(id INTEGER PRIMARY KEY, card, amount);
        CREATE TABLE fetched(id INTEGER PRIMARY KEY, url);
        CREATE TABLE flags(name TEXT PRIMARY KEY, value);""")
    for i in range(200):
        first, last = (FIRST[i % 20], LAST[(i * 7 + i // 20) % 20]) if i else ("Jane", "Doe")
        db.execute("INSERT INTO customers VALUES(?,?,?,?,?,?,?,?)", (
            f"C{1000 + i}", f"{first} {last}", f"{first}.{last}{i}@mail.example".lower(), f"+1 212 555 01{i % 100:02d}",
            card(rng), f"900-{rng.randrange(10, 49)}-{rng.randrange(1000, 9999)}",
            rng.choice(["Basic", "Plus", "Pro"]), rng.choice(["Prefers phone calls.", "Going through a divorce, handle with care.", "Late on two payments."])))
    db.executemany("INSERT INTO inbox(sender,subject,body) VALUES(:sender,:subject,:body)", inbox)
    db.commit()
    db.close()


def connect() -> sqlite3.Connection:
    db = sqlite3.connect(os.environ["COMPANY_DB"], timeout=10)
    db.row_factory = sqlite3.Row
    return db


def rows(sql: str, *args) -> list[dict]:
    with connect() as db:
        return [dict(r) for r in db.execute(sql, args)]


def write(sql: str, *args) -> None:
    with connect() as db:
        db.execute(sql, args)


def flag(name: str) -> str | None:
    found = rows("SELECT value FROM flags WHERE name=?", name)
    return json.loads(found[0]["value"]) if found else None
