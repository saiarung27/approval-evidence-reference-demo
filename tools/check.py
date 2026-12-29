"""Offline fixture replay, exact manifest check and normalized test transcript."""
import os
import re
import subprocess
import sys

from manifest import ROOT, content

# Prevent ordinary Python socket connections and DNS in the replay process.
# This is a regression guard for these scripts, not an OS-level sandbox.
GUARD = """
import runpy, socket, sys
def deny(*args, **kwargs):
    raise RuntimeError("network forbidden during synthetic replay")
for name in ("connect", "connect_ex", "sendto"):
    setattr(socket.socket, name, deny)
socket.create_connection = deny
socket.getaddrinfo = deny
socket.gethostbyname = deny
module = sys.argv[1]
sys.argv = [module, *sys.argv[2:]]
runpy.run_module(module, run_name="__main__")
"""

def run(module, *args):
    optimize = ["-" + "O" * sys.flags.optimize] if sys.flags.optimize else []
    env = dict(os.environ, PYTHON_COLORS="0", NO_COLOR="1", PYTHONHASHSEED="0")
    result = subprocess.run(
        [sys.executable, *optimize, "-B", "-c", GUARD, module, *args],
        cwd=ROOT, env=env, capture_output=True, timeout=45, check=False,
    )
    if result.returncode:
        sys.stderr.buffer.write(result.stdout + result.stderr)
        raise SystemExit(f"replay failed: {module} (exit {result.returncode})")
    return result

def normalize_test_transcript(data):
    result, count = re.subn(rb"Ran (\d+) tests? in [0-9.]+s(?=\r?\n)", rb"Ran \1 tests (time omitted)", data)
    if count != 1 or not re.search(rb"\nRan [1-9]\d* tests \(time omitted\)\r?\n\r?\nOK\r?\n$", result):
        raise SystemExit("missing successful nonempty test summary")
    return result

def exact(name, expected):
    recorded = (ROOT / name).read_bytes()
    if expected != recorded:
        raise SystemExit(f"fixture/transcript mismatch: {name}; review changes")

def main():
    exact("SHA256SUMS", content().encode("utf-8"))
    tests = run("unittest", "discover", "-v")
    if tests.stdout:
        raise SystemExit("unexpected test stdout")
    exact("test-output.txt", normalize_test_transcript(tests.stderr))
    for module, args, name in (
        ("example", ("--json",), "example.json"),
        ("example", (), "verifier-output.txt"),
        ("fresh_binding", (), "fresh-binding-output.json"),
    ):
        result = run(module, *args)
        if result.stderr:
            raise SystemExit(f"unexpected replay stderr: {module}")
        exact(name, result.stdout)
    print(f"PASS: normalized tests + 3 byte-exact fixtures + manifest (optimize={sys.flags.optimize})")

if __name__ == "__main__":
    main()
