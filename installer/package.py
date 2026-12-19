"""Bundle StomaStrazh from a MinGW x64 build and the matching MSYS2 UCRT64 prefix."""

import argparse
import hashlib
import os
from pathlib import Path, PureWindowsPath
import shutil
import subprocess
import tempfile
import zipfile

import pefile

ROOT = Path(__file__).resolve().parents[1]
PRODUCT = "StomaStrazh"
VERSION = "1.0.1"
WINDOWS_DLLS = set("""
advapi32 authz bcrypt bcryptprimitives comctl32 comdlg32 crypt32 d3d9 d3d11 d3d12
dnsapi dwmapi dwrite dxgi gdi32 imm32 iphlpapi kernel32 mpr mscms msvcrt netapi32
ntdll ole32 oleaut32 powrprof propsys rpcrt4 secur32 setupapi shcore shell32 shlwapi
ucrtbase user32 userenv usp10 uxtheme version winhttp winmm wldap32 ws2_32 wsock32 wtsapi32
""".split())


def dependencies(binary):
    with pefile.PE(str(binary), fast_load=True) as image:
        if image.FILE_HEADER.Machine != pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_AMD64"]:
            raise ValueError(f"{binary} must be x64")
        image.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
        ])
        for table in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            for entry in getattr(image, table, []):
                name = entry.dll.decode("ascii").lower()
                if not name.startswith(("api-ms-win-", "ext-ms-win-")) and name.removesuffix(".dll") not in WINDOWS_DLLS:
                    yield name


def deploy_runtime(stage, prefix):
    plugins = prefix / "share/qt6/plugins"
    for plugin in ("platforms/qwindows.dll", "platforms/qoffscreen.dll", "styles/qmodernwindowsstyle.dll", "imageformats/qico.dll"):
        (stage / plugin).parent.mkdir(exist_ok=True)
        shutil.copyfile(plugins / plugin, stage / plugin)
    runtime = {p.name.lower(): p for p in (prefix / "bin").glob("*.dll")}
    binaries = list(stage.glob("*.exe")) + list(stage.glob("*/*.dll"))
    copied = set()
    while binaries:
        binary = binaries.pop()
        for name in dependencies(binary):
            if name in copied:
                continue
            if name not in runtime:
                raise ValueError(f"Unresolved dependency of {binary.name}: {name}")
            library = runtime[name]
            shutil.copyfile(library, stage / library.name)
            copied.add(name)
            binaries.append(library)


def verify_engine(engine):
    libraries = {p.name.lower() for p in engine.glob("*.dll")}
    for file in ("libclamav.dll", "freshclam.exe", "COPYING.txt", "SOURCES.txt",
                 "seed/main.cvd", "seed/daily.cvd", "seed/bytecode.cvd"):
        if not (engine / file).is_file():
            raise ValueError(f"Missing ClamAV component: {file}")
    for binary in engine.iterdir():
        if binary.suffix.lower() in (".dll", ".exe"):
            for name in dependencies(binary):
                if name not in libraries:
                    raise ValueError(f"Unresolved ClamAV dependency of {binary.name}: {name}")
    for line in (engine / "SOURCES.txt").read_text(encoding="utf-8").splitlines():
        if len(line) > 66 and line[64:66] == "  ":
            filename = line[66:]
            if Path(filename).name != filename or digest(engine / "seed" / filename) != line[:64]:
                raise ValueError(f"Damaged ClamAV seed: {filename}")


def digest(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stage_app(build, prefix, engine, stage):
    verify_engine(engine)
    stage.mkdir()
    for name in ("StomaStrazh.exe", "stomastrazh-cli.exe"):
        shutil.copyfile(build / name, stage / name)
    shutil.copytree(ROOT / "data", stage / "data")
    shutil.copytree(ROOT / "tests" / "fixtures", stage / "tests" / "fixtures")
    deploy_runtime(stage, prefix)
    shutil.copytree(engine, stage / "engine")
    licenses = stage / "licenses"
    for component in ("brotli", "bzip2", "double-conversion", "freetype", "gettext-runtime",
                      "glib2", "graphite2", "harfbuzz", "libb2", "libgcc", "libiconv", "libpng",
                      "libstdc++", "libwinpthread", "md4c", "pcre2", "qt6-base", "sqlite", "zlib", "zstd"):
        shutil.copytree(prefix / "share/licenses" / component, licenses / component)
    icu = next((prefix / "share/icu").glob("*/LICENSE"))
    shutil.copyfile(icu, licenses / "ICU-LICENSE.txt")
    shutil.copyfile(ROOT / "installer/THIRD_PARTY.txt", stage / "THIRD_PARTY.txt")
    shutil.copyfile(ROOT / "README.md", stage / "README.md")


def write_manifest(stage, manifest):
    entries = []
    directories = []
    for path in sorted(stage.rglob("*")):
        relative = str(PureWindowsPath(path.relative_to(stage))).replace("$", "$$")
        if path.is_file():
            entries.append(f'Delete "$INSTDIR\\{relative}"')
        else:
            directories.append(f'RMDir "$INSTDIR\\{relative}"')
    manifest.write_text("\n".join(entries + directories[::-1]) + "\n", encoding="utf-8-sig")


def package(options):
    destination = options.output.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination) as folder:
        folder = Path(folder)
        stage = folder / PRODUCT
        stage_app(options.build, options.prefix, options.engine, stage)
        manifest = folder / "uninstall.nsh"
        write_manifest(stage, manifest)
        files = sorted(path for path in stage.rglob("*") if path.is_file())
        size = sum(path.stat().st_size for path in files)
        setup = folder / "StomaStrazh-Setup-x64.exe"
        flag = "/" if os.name == "nt" else "-"
        defines = {
            "APPICON": ROOT / "resources/StomaStrazh.ico", "OUTPUT": setup, "VERSION": VERSION,
            "SIZE_KB": size // 1024, "PAYLOAD": stage / "*", "MANIFEST": manifest,
        }
        subprocess.run([
            options.makensis, f"{flag}V2", f"{flag}INPUTCHARSET", "UTF8",
            *(f"{flag}D{name}={value}" for name, value in defines.items()),
            str(ROOT / "installer/setup.nsi"),
        ], check=True)
        portable = folder / "StomaStrazh-Portable-x64.zip"
        with zipfile.ZipFile(portable, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=5) as archive:
            for path in files:
                archive.write(path, path.relative_to(folder),
                              compress_type=zipfile.ZIP_STORED if path.suffix == ".cvd" else zipfile.ZIP_DEFLATED)
        with zipfile.ZipFile(portable) as archive:
            failed = archive.testzip()
            if failed:
                raise ValueError(f"ZIP verification failed on {failed}")
        checksums = folder / "SHA256SUMS.txt"
        checksums.write_text("".join(f"{digest(path)}  {path.name}\n" for path in (setup, portable)),
                             encoding="ascii")
        for path in (setup, portable, checksums):
            path.replace(destination / path.name)
        print(f"Packaged {len(files)} files ({size // 1048576} MiB) into {destination}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", required=True, type=Path, help="directory with the two release executables")
    parser.add_argument("--prefix", required=True, type=Path, help="MSYS2 UCRT64 prefix")
    parser.add_argument("--engine", required=True, type=Path, help="output of tools/prepare_clam.py")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--makensis", default="makensis", help="NSIS 3.11+ compiler")
    package(parser.parse_args())
