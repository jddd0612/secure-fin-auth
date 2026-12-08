"""Build the submission archives. Standard library only, so it runs unchanged on Windows and Linux.

    python scripts/package_submission.py code G03        # source archive (needs git_log.txt)
    python scripts/package_submission.py evidence G03    # test evidence pack (needs reports/)

Create the Git log first, from the repository root:
    git log --stat --decorate --graph > git_log.txt

Output goes to dist/. The script refuses to write an archive that contains a forbidden file
(.env, keys, databases, virtualenvs, caches) or a JWT-shaped string.
"""
import hashlib
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
CODE_DIRS = ["app", "scripts", "tests", "docs"]
CODE_FILES = ["README.md", ".env.example", ".gitignore", "requirements.txt", "sonar-project.properties", "git_log.txt"]
FORBIDDEN_SUFFIXES = {".pem", ".key", ".db", ".db-journal", ".pyc", ".zip"}
FORBIDDEN_NAMES = {".env"}
FORBIDDEN_PARTS = {"__pycache__", ".venv", "venv", "certs", "data", ".pytest_cache", "reports", "dist"}
JWT_RE = re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")


def _allowed(rel: Path) -> bool:
    if rel.name in FORBIDDEN_NAMES or rel.suffix in FORBIDDEN_SUFFIXES:
        return False
    return not any(part in FORBIDDEN_PARTS for part in rel.parts)


def _collect_code() -> list[Path]:
    files: list[Path] = []
    for d in CODE_DIRS:
        files += [p for p in (ROOT / d).rglob("*") if p.is_file() and _allowed(p.relative_to(ROOT))]
    files += [ROOT / name for name in CODE_FILES if (ROOT / name).exists()]
    return files


def _write_zip(out: Path, files: list[Path], extra: dict[str, str], check_names: bool) -> None:
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for f in files:
            z.write(f, f.relative_to(ROOT).as_posix())
        for name, text in extra.items():
            z.writestr(name, text)
    with zipfile.ZipFile(out) as z:
        names = z.namelist()
        bodies = {n: z.read(n) for n in names}
    problems = [n for n in names if check_names and not _allowed(Path(n))]
    problems += [n for n, body in bodies.items() if n.endswith((".pem", ".key", ".db")) or JWT_RE.search(body)]
    if problems:
        out.unlink()
        raise SystemExit(f"Refusing to write {out.name}: {problems}")


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[1] not in {"code", "evidence"}:
        print(__doc__)
        return 2
    kind, group = argv[1], argv[2]
    if not re.fullmatch(r"G\d{2}", group):
        raise SystemExit("Group must look like G03")
    DIST.mkdir(exist_ok=True)

    if kind == "code":
        if not (ROOT / "git_log.txt").exists():
            raise SystemExit("git_log.txt is missing. Export it first (see the docstring).")
        out = DIST / f"ITS68504_A2_{group}_Code.zip"
        _write_zip(out, _collect_code(), {}, check_names=True)
    else:
        files = sorted(p for p in (ROOT / "reports").rglob("*") if p.is_file())
        if not files:
            raise SystemExit("reports/ is empty. Run scripts/security_scan.sh first.")
        manifest = "\n".join(
            f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(ROOT).as_posix()}" for f in files
        )
        out = DIST / f"ITS68504_A2_{group}_TestEvidence.zip"
        _write_zip(out, files, {"MANIFEST.sha256.txt": manifest + "\n"}, check_names=False)

    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    print(f"Wrote {out.relative_to(ROOT).as_posix()}")
    print(f"SHA-256: {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
