"""Pack the Windows runtime and a signed CVD set obtained with FreshClam."""

import argparse
import hashlib
from pathlib import Path
import shutil
import zipfile

VERSION = "1.5.5"
ARCHIVE_HASH = "90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4"


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stage(archive, databases, output):
    if checksum(archive) != ARCHIVE_HASH:
        raise ValueError(f"Expected clamav-{VERSION}.win.x64.zip from Cisco")
    output.mkdir(parents=True, exist_ok=False)
    prefix = f"clamav-{VERSION}.win.x64/"
    with zipfile.ZipFile(archive) as source:
        for entry in source.namelist():
            if not entry.startswith(prefix) or entry.endswith("/"):
                continue
            path = Path(entry.removeprefix(prefix))
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("Invalid archive entry")
            if (path.parts[0] in ("certs", "COPYING") or path.suffix == ".dll"
                    or path.name in ("COPYING.txt", "freshclam.exe", "README.md")):
                target = output / path
                target.parent.mkdir(parents=True, exist_ok=True)
                with source.open(entry) as src, target.open("xb") as file:
                    shutil.copyfileobj(src, file)
    seed = output / "seed"
    seed.mkdir()
    manifest = [
        f"ClamAV {VERSION}, Cisco Systems, Inc. and contributors. See COPYING.txt and COPYING/.",
        f"https://www.clamav.net/downloads/production/clamav-{VERSION}.win.x64.zip",
        f"https://github.com/Cisco-Talos/clamav/tree/clamav-{VERSION}",
        f"SHA-256 of archive: {ARCHIVE_HASH}",
        "Original CVD databases from https://database.clamav.net/ (FreshClam).",
        "Each CVD contains COPYING (GNU GPL v2).",
    ]
    for name in ("main", "daily", "bytecode"):
        source = databases / f"{name}.cvd"
        with source.open("rb") as stream:
            fields = stream.read(512).decode("ascii").split(":")
        if fields[0] != "ClamAV-VDB" or not fields[2].isdigit():
            raise ValueError(f"Invalid CVD header in {name}")
        signature = databases / f"{name}-{fields[2]}.cvd.sign"
        manifest.append(f"{name} v{fields[2]}, {fields[1]}")
        for path in (source, signature):
            shutil.copyfile(path, seed / path.name)
            manifest.append(f"{checksum(path)}  {path.name}")
    (output / "SOURCES.txt").write_text("\n".join(manifest) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help=f"clamav-{VERSION}.win.x64.zip")
    parser.add_argument("databases", type=Path, help="directory with signed CVDs (ScriptedUpdates no)")
    parser.add_argument("output", type=Path, help="new engine directory")
    args = parser.parse_args()
    stage(args.archive, args.databases, args.output)
