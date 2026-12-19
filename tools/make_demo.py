"""Создать SQLite-базу с контрольными сигнатурами SS и EICAR."""

import argparse
import hashlib
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

SAMPLE = b"StomaStrazh lab 3\n"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def make_demo(directory: Path, sample: bool) -> None:
    directory.mkdir()  # A fresh directory protects existing files on repeated runs.
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    records = [
        (hashlib.sha256(SAMPLE).hexdigest(), "StomaStrazh.Test.Lab3", "StomaStrazh", 1, created_at),
        ("d91f2a5cfc91775985fa31e7168a7757c2af54a8057cd709e3e40278ba2d62b6",
         "СтомаСтраж.УчебнаяУгроза", "SS", 1, created_at),
        (EICAR_SHA256, "EICAR-Test-File", "EICAR", 1, created_at),
    ]
    with closing(sqlite3.connect(directory / "signatures.db")) as db, db:
        db.execute("PRAGMA user_version = 1")
        db.execute("""
            CREATE TABLE signatures (
                sha256 TEXT PRIMARY KEY NOT NULL
                    CHECK(length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
                threat_name TEXT NOT NULL CHECK(length(trim(threat_name)) > 0),
                source TEXT,
                signature_version INTEGER,
                created_at TEXT
            )
        """)
        db.executemany(
            "INSERT INTO signatures (sha256, threat_name, source, signature_version, created_at) "
            "VALUES (?, ?, ?, ?, ?)", records,
        )
    if sample:
        (directory / "sample.bin").write_bytes(SAMPLE)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="путь к новому каталогу")
    parser.add_argument("--sample", action="store_true", help="также создать контрольный sample.bin")
    args = parser.parse_args()
    try:
        make_demo(args.directory, args.sample)
    except FileExistsError:
        parser.exit(1, "Каталог уже существует. Укажите новый каталог.\n")
    except (OSError, sqlite3.Error) as exc:
        parser.exit(1, f"Не удалось создать демонстрационный набор: {exc}\n")
