"""Подготовить локальный пакет новых контрольных сумм СтомаСтраж SSUPD v1."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re

SAMPLE = b"StomaStrazh offline update test\n"


def make_package(records, version, damaged=False):
    if not 2 <= version <= 2_147_483_647:
        raise ValueError("Недопустимая версия набора")
    if not isinstance(records, list) or not 1 <= len(records) <= 50000:
        raise ValueError("Ожидается список от 1 до 50000 сигнатур")
    seen = set()
    for rec in records:
        if not isinstance(rec, dict):
            raise ValueError("Запись должна быть объектом JSON")
        digest = rec.get("sha256")
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest) or digest in seen:
            raise ValueError("Некорректный или повторяющийся SHA-256")
        seen.add(digest)
        for key, text, limit in (("threat_name", rec.get("threat_name"), 256),
                                 ("source", rec.get("source", "SSUPD"), 128)):
            if (not isinstance(text, str) or not text.strip() or "\0" in text or
                    len(text.encode("utf-16-le")) // 2 > limit):
                raise ValueError("Некорректное поле " + key)
    data = {"schema_version": 1, "signature_version": version, "signatures": records}
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    manifest = {"format_version": 1, "signature_version": version,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "sha256": hashlib.sha256(payload).hexdigest()}
    if damaged:
        payload = payload.replace(b"schema_version", b"Schema_version", 1)
    result = json.dumps({"manifest": manifest, "payload": base64.b64encode(payload).decode("ascii")})
    if len(result) > 16 * 1024 * 1024:
        raise ValueError("Пакет превышает лимит 16 МиБ")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="имя нового файла .ssupd")
    parser.add_argument("--version", required=True, type=int, help="версия выше текущей")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--records", type=Path, help="JSON со списком новых сигнатур")
    source.add_argument("--demo", action="store_true", help="контрольная сигнатура безопасной строки")
    parser.add_argument("--test-damage", action="store_true", help="намеренно повредить пакет для T15")
    args = parser.parse_args()
    try:
        if args.demo:
            records = [{"sha256": hashlib.sha256(SAMPLE).hexdigest(),
                        "threat_name": "StomaStrazh.Test.Update", "source": "SSUPD"}]
        else:
            records = json.loads(args.records.read_text(encoding="utf-8"))
        package = make_package(records, args.version, args.test_damage)
        with args.output.open("x", encoding="ascii") as output:
            output.write(package)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Ошибка подготовки пакета: {error}\n")
