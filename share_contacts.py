"""Saved share recipients, scoped to the signed-in AnyShare account."""
import sqlite3
from contextlib import closing
from pathlib import Path

from pansh_paths import DATA_DIR
from pansh_share import Recipient


class ShareContacts:
    def __init__(self, account_id: str, data_dir: Path = DATA_DIR):
        self.account_id = account_id
        data_dir.mkdir(parents=True, exist_ok=True)
        self.path = data_dir / "share-contacts.sqlite3"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS recipients (
                    owner TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    accessor TEXT NOT NULL,
                    name TEXT NOT NULL,
                    account TEXT NOT NULL,
                    department TEXT NOT NULL,
                    PRIMARY KEY (owner, kind, accessor)
                )
            """)

    def load(self) -> list[Recipient]:
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute("""
                SELECT accessor, kind, name, account, department FROM recipients
                WHERE owner = ? ORDER BY name, kind, accessor
            """, (self.account_id,))
            return [Recipient(*row) for row in rows]

    def add(self, recipients: list[Recipient]) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executemany("INSERT OR REPLACE INTO recipients VALUES (?, ?, ?, ?, ?, ?)",
                           ((self.account_id, r.accessortype, r.accessorid, r.name, r.account, r.deppath)
                            for r in recipients))

    def remove(self, recipient: Recipient) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM recipients WHERE owner = ? AND kind = ? AND accessor = ?",
                       (self.account_id, *recipient.identity))
