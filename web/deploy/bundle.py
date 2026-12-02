"""Build the two folders the Lambda is made from. Run automatically by app.py.

  .deps/python/  third-party packages for the Lambda layer (Linux wheels, Python 3.13).
                 Rebuilt only when lambda-requirements.txt changes.
  .code/         our own files: web/app.py, web/lambda_handler.py, web/static/,
                 and agent/chat.py (copied as-is, never edited). Rebuilt every time.
"""
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

DEPLOY = Path(__file__).resolve().parent
WEB = DEPLOY.parent
REPO = WEB.parent
REQUIREMENTS = DEPLOY / "lambda-requirements.txt"
DEPS = DEPLOY / ".deps"
CODE = DEPLOY / ".code"


def build_deps():
    stamp = DEPS / ".stamp"
    want = hashlib.sha256(REQUIREMENTS.read_bytes()).hexdigest()
    if stamp.exists() and stamp.read_text() == want:
        return DEPS
    shutil.rmtree(DEPS, ignore_errors=True)
    print("bundle: installing Lambda packages (one time)...", file=sys.stderr)
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
         "--target", str(DEPS / "python"),
         "--platform", "manylinux2014_x86_64", "--implementation", "cp",
         "--python-version", "3.13", "--only-binary=:all:",
         "-r", str(REQUIREMENTS)],
        check=True,
    )
    for junk in (DEPS / "python").glob("**/__pycache__"):
        shutil.rmtree(junk, ignore_errors=True)
    stamp.write_text(want)
    return DEPS


def build_code():
    shutil.rmtree(CODE, ignore_errors=True)
    CODE.mkdir(parents=True)
    shutil.copy2(WEB / "app.py", CODE / "app.py")
    shutil.copy2(WEB / "lambda_handler.py", CODE / "lambda_handler.py")
    shutil.copy2(REPO / "agent" / "chat.py", CODE / "chat.py")
    shutil.copytree(WEB / "static", CODE / "static")
    return CODE


def build():
    return str(build_code()), str(build_deps())


if __name__ == "__main__":
    print(build())
