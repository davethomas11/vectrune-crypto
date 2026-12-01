"""Install the add-on into a disposable Rune app and call its HTTP route."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


ROOT = Path(__file__).resolve().parents[1]


def request(port, data):
    req = Request(
        f"http://127.0.0.1:{port}/seal", data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        response = urlopen(req, timeout=10)
    except HTTPError as error:
        response = error
    with response:
        return response.status, response.read().decode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vectrune", default="vectrune")
    parser.add_argument("--source", default=ROOT.as_uri(),
                        help="Git URL for the package, default is this checkout")
    parser.add_argument("--rev", help="Package commit, default is this checkout's HEAD")
    args = parser.parse_args()
    revision = args.rev or subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True,
    ).strip()
    library = Path(os.environ.get("VECTRUNE_CRYPTO_LIBRARY", ROOT / "target/debug" /
                   ("libvectrune_crypto.dylib" if sys.platform == "darwin" else "libvectrune_crypto.so"))).resolve()
    binary = shutil.which(args.vectrune)
    if not binary:
        parser.error("Vectrune executable was not found")

    with TemporaryDirectory(prefix="crypto-rune-test-") as tmp:
        folder = Path(tmp)
        example = folder / "encrypt.rune"
        shutil.copyfile(ROOT / "examples/encrypt.rune", example)
        public = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        public_path = folder / "public.pem"
        public_path.write_bytes(public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
        env = os.environ | {
            "VECTRUNE_CRYPTO_PYTHON": sys.executable,
            "VECTRUNE_CRYPTO_PUBLIC_KEY": str(public_path),
        }

        def run(*command):
            subprocess.run([binary, *command], cwd=folder, env=env, check=True, timeout=30)

        run("deps", "add", args.source, "--rev", revision, "--name", "crypto")
        run("deps", "update")
        digest = hashlib.sha256(library.read_bytes()).hexdigest()
        run("native", "approve", "crypto", str(library), "--sha256", digest)
        run("check", "encrypt.rune", "--deny-warnings")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        logfile = folder / "vectrune.log"
        with logfile.open("w") as log:
            process = subprocess.Popen([binary, "encrypt.rune", "--port", str(port)],
                                       cwd=folder, env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 20
                while process.poll() is None and time.monotonic() < deadline:
                    try:
                        status, response = request(port, {"label": "Sample", "note": 1})
                    except URLError:
                        time.sleep(0.2)
                        continue
                    assert status == 400, (status, response)
                    break
                else:
                    raise RuntimeError("Rune example did not start")
                status, response = request(port, {"label": "Sample", "note": "Synthetic fixture"})
                assert status == 200, (status, response)
                envelope = json.loads(response)
                assert envelope["format"] == "aws-encryption-sdk"
                assert set(envelope["fields"]) == {"label", "note"}
                assert "Synthetic fixture" not in response
                print("PASS installed, approved, and invoked crypto.encrypt through Rune REST.")
            except Exception:
                print(logfile.read_text(errors="replace"))
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


if __name__ == "__main__":
    main()
