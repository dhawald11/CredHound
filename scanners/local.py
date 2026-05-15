import os
from pathlib import Path
from typing import Generator
from patterns import compile_patterns, SKIP_EXTENSIONS, SKIP_NAMES


def _should_skip(path: Path) -> bool:
    if path.suffix.lower() in SKIP_EXTENSIONS:
        return True
    if path.name in SKIP_NAMES or path.name.startswith("."):
        # Still scan dotenv/config files
        if path.name in {".env", ".env.example", ".env.local", ".envrc"}:
            return False
        return True
    return False


def _scan_file(path: Path, compiled_patterns) -> list[dict]:
    findings = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
        for line_num, line in enumerate(content.splitlines(), 1):
            for name, pattern, severity in compiled_patterns:
                match = pattern.search(line)
                if match:
                    # Redact the matched value in the snippet
                    snippet = line.strip()[:120]
                    findings.append({
                        "source":    "local",
                        "location":  str(path),
                        "line":      line_num,
                        "type":      name,
                        "severity":  severity,
                        "snippet":   snippet,
                    })
    except (PermissionError, OSError):
        pass
    return findings


def scan(path: str, compiled_patterns=None) -> Generator[dict, None, None]:
    if compiled_patterns is None:
        compiled_patterns = compile_patterns()

    root = Path(path).expanduser().resolve()

    if root.is_file():
        yield from _scan_file(root, compiled_patterns)
        return

    for dirpath, dirnames, filenames in os.walk(root):
        # Prune directories in-place to skip recursing into them
        dirnames[:] = [
            d for d in dirnames
            if d not in SKIP_NAMES and not d.startswith(".")
        ]

        for filename in filenames:
            file_path = Path(dirpath) / filename
            if not _should_skip(file_path):
                yield from _scan_file(file_path, compiled_patterns)
