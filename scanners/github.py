import base64
import os
from typing import Generator

from patterns import compile_patterns, SKIP_EXTENSIONS


def _decode_content(encoded: str) -> str:
    try:
        return base64.b64decode(encoded).decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _scan_file_content(content: str, location: str, compiled_patterns) -> list[dict]:
    findings = []
    for line_num, line in enumerate(content.splitlines(), 1):
        for name, pattern, severity in compiled_patterns:
            if pattern.search(line):
                findings.append({
                    "source":   "github",
                    "location": location,
                    "line":     line_num,
                    "type":     name,
                    "severity": severity,
                    "snippet":  line.strip()[:120],
                })
    return findings


def _walk_repo(repo, tree_sha: str | None = None, path: str = "") -> Generator:
    """Recursively yield blob items from a GitHub tree."""
    try:
        tree = repo.get_git_tree(tree_sha or repo.get_branch(repo.default_branch).commit.sha, recursive=False)
    except Exception:
        return

    for item in tree.tree:
        item_path = f"{path}/{item.path}".lstrip("/")
        if item.type == "blob":
            yield item_path, item.sha
        elif item.type == "tree":
            yield from _walk_repo(repo, item.sha, item_path)


def scan(repo_name: str, token: str | None = None, compiled_patterns=None) -> Generator[dict, None, None]:
    """
    Scan a GitHub repository for credentials.

    repo_name: 'owner/repo' or a full GitHub URL
    token:     GitHub PAT (falls back to GITHUB_TOKEN env var)
    """
    try:
        from github import Github, GithubException
    except ImportError:
        raise RuntimeError("PyGithub not installed. Run: pip install PyGithub")

    if compiled_patterns is None:
        compiled_patterns = compile_patterns()

    token = token or os.environ.get("GITHUB_TOKEN")
    g = Github(token) if token else Github()

    # Normalise repo_name from URL if needed
    if "github.com/" in repo_name:
        repo_name = repo_name.split("github.com/")[-1].rstrip("/")

    try:
        repo = g.get_repo(repo_name)
    except Exception as e:
        raise RuntimeError(f"Cannot access repository '{repo_name}': {e}")

    skip_exts = SKIP_EXTENSIONS

    for file_path, blob_sha in _walk_repo(repo):
        ext = os.path.splitext(file_path)[1].lower()
        if ext in skip_exts:
            continue

        try:
            blob = repo.get_git_blob(blob_sha)
            if blob.encoding == "base64":
                content = _decode_content(blob.content)
            else:
                content = blob.content
        except Exception:
            continue

        location = f"github:{repo_name}/{file_path}"
        findings = _scan_file_content(content, location, compiled_patterns)
        yield from findings
