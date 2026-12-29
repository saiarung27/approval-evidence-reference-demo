"""Explicit release file allowlist and deterministic SHA-256 manifest."""
from pathlib import Path
import hashlib

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {
    ".github/workflows/ci.yml", ".gitignore", "README.md",
    "SECURITY.md", "CONTRIBUTING.md", "RELEASING.md",
    "action_reference.py", "example.py", "fixture_signer.py", "fresh_binding.py",
    "test_action_reference.py", "test_example.py", "test_fresh_binding.py",
    "example.json", "fresh-binding-output.json", "verifier-output.txt",
    "test-output.txt", "requirements.txt", "requirements-audit.txt",
    "tools/check.py", "tools/manifest.py",
}
# Include legal files if added by the owner after license and notice review.
OPTIONAL = {"LICENSE", "NOTICE"}

def release_files():
    result = []
    for name in sorted(REQUIRED | OPTIONAL):
        path = ROOT / name
        if name in OPTIONAL and not path.exists() and not path.is_symlink():
            continue
        if not path.is_file() or any(p.is_symlink() for p in (path, *path.parents) if p != ROOT and ROOT in p.parents):
            raise ValueError(f"missing or unsafe release file: {name}")
        result.append(path)
    return result

def content():
    return "".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(ROOT).as_posix()}\n"
        for path in release_files()
    )

if __name__ == "__main__":
    (ROOT / "SHA256SUMS").write_text(content(), encoding="utf-8")
