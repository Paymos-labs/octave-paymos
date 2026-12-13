#!/usr/bin/env python3
"""Build a deterministic GNU Octave pkg-installable tarball (paymos-1.0.0.tar.gz).

Top-level directory inside the archive is `paymos/`, excluding development and CI
artifacts (`.git`, `.github`, `scripts`, `tests`, `.gitignore`, etc.).
Prints the SHA-256 digest of the generated archive.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import pathlib
import re
import tarfile

PACKAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
EXCLUDED_TOP_LEVEL = {
    ".git",
    ".github",
    ".gitignore",
    ".pytest_cache",
    "__pycache__",
    "build",
    "dist",
    "fntests.log",
    "octave-workspace",
    "scripts",
    "tests",
}
FIXED_MTIME = 1797206400  # 2026-12-14T00:00:00Z


def read_package_metadata(root: pathlib.Path) -> tuple[str, str]:
    desc_path = root / "DESCRIPTION"
    text = desc_path.read_text(encoding="utf-8")
    name_m = re.search(r"^Name:\s*(\S+)\s*$", text, re.MULTILINE)
    ver_m = re.search(r"^Version:\s*(\S+)\s*$", text, re.MULTILINE)
    if not name_m or not ver_m:
        raise ValueError("DESCRIPTION must declare Name and Version")
    return name_m.group(1), ver_m.group(1)


def iter_package_files(root: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if not rel.parts:
            continue
        if rel.parts[0] in EXCLUDED_TOP_LEVEL:
            continue
        if any(part in {".git", "__pycache__", ".pytest_cache"} for part in rel.parts):
            continue
        if path.is_file() and not path.name.endswith(".tar.gz"):
            files.append(path)
    return files


def build_tarball(root: pathlib.Path, output_path: pathlib.Path | None = None) -> tuple[pathlib.Path, str]:
    pkg_name, pkg_version = read_package_metadata(root)
    if output_path is None:
        output_path = root / f"{pkg_name}-{pkg_version}.tar.gz"
    else:
        output_path = pathlib.Path(output_path)

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        seen_dirs: set[str] = set()

        def ensure_dir(arc_dir: str) -> None:
            parts = arc_dir.split("/")
            for idx in range(1, len(parts) + 1):
                prefix = "/".join(parts[:idx])
                if prefix in seen_dirs:
                    continue
                seen_dirs.add(prefix)
                di = tarfile.TarInfo(name=prefix)
                di.type = tarfile.DIRTYPE
                di.mode = 0o755
                di.uid = 0
                di.gid = 0
                di.uname = ""
                di.gname = ""
                di.mtime = FIXED_MTIME
                tf.addfile(di)

        ensure_dir(pkg_name)
        for src in iter_package_files(root):
            rel_posix = src.relative_to(root).as_posix()
            arc_name = f"{pkg_name}/{rel_posix}"
            parent = "/".join(arc_name.split("/")[:-1])
            if parent:
                ensure_dir(parent)

            raw = src.read_bytes()
            # Normalize text files to LF for cross-platform Octave pkg compatibility
            if src.suffix.lower() not in {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf"}:
                raw = raw.replace(b"\r\n", b"\n")

            ti = tarfile.TarInfo(name=arc_name)
            ti.size = len(raw)
            ti.mode = 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mtime = FIXED_MTIME
            tf.addfile(ti, io.BytesIO(raw))

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=9, mtime=0) as gz:
        gz.write(tar_buf.getvalue())

    archive_bytes = gz_buf.getvalue()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(archive_bytes)
    sha256_hex = hashlib.sha256(archive_bytes).hexdigest()
    return output_path, sha256_hex


def main() -> int:
    parser = argparse.ArgumentParser(description="Build deterministic GNU Octave paymos tarball.")
    parser.add_argument("--output", "-o", default=None, help="Output .tar.gz path")
    args = parser.parse_args()
    out_path, digest = build_tarball(PACKAGE_ROOT, pathlib.Path(args.output) if args.output else None)
    print(f"{digest}  {out_path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
