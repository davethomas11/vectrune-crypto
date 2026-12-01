"""Install the add-on into a disposable Rune app and call its HTTP route."""

import argparse
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from test_interop import Abi, FIELDS, KEY_ID, kms_environment, kms_server


ROOT = Path(__file__).resolve().parents[1]


def request(port, route, data):
    req = Request(
        f"http://127.0.0.1:{port}/{route}", data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        response = urlopen(req, timeout=10)
    except HTTPError as error:
        response = error
    with response:
        return response.status, response.read().decode()


@contextmanager
def serve(binary, folder, example, env, route, probe, expected_status=400):
    subprocess.run([binary, "check", example, "--deny-warnings"], cwd=folder,
                   env=env, check=True, timeout=30)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    logfile = folder / "vectrune.log"
    with logfile.open("w") as log:
        process = subprocess.Popen([binary, example, "--port", str(port)], cwd=folder,
                                   env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 20
            while process.poll() is None and time.monotonic() < deadline:
                try:
                    status, _ = request(port, route, probe)
                except URLError:
                    time.sleep(0.2)
                    continue
                assert status == expected_status, status
                break
            else:
                raise RuntimeError(f"Rune example {example} did not start")
            yield lambda data: request(port, route, data)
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
        for example in ("encrypt.rune", "primitives.rune", "kms_decrypt.rune"):
            shutil.copyfile(ROOT / "examples" / example, folder / example)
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
        with serve(binary, folder, "encrypt.rune", env, "seal", {"label": "Sample", "note": 1}) as seal:
            status, response = seal(FIELDS)
            assert status == 200, (status, response)
            envelope = json.loads(response)
            assert envelope["format"] == "aws-encryption-sdk"
            assert set(envelope["fields"]) == set(FIELDS)
            assert FIELDS["note"] not in response
            print("PASS installed, approved, and invoked crypto.encrypt through Rune REST.")

        key = bytes(range(32))
        key_file = folder / "synthetic-key"
        key_file.write_bytes(key)
        primitive_env = os.environ | {"VECTRUNE_CRYPTO_HMAC_KEY": str(key_file)}
        with serve(binary, folder, "primitives.rune", primitive_env, "check", {}) as check:
            message = FIELDS["note"]
            tag = hmac.digest(key, message.encode(), "sha256").hex()
            status, response = check({"message": message, "tag": tag})
            assert status == 200, (status, response)
            proof = json.loads(response)
            assert proof["valid"] is True and len(proof["token"]) == 43
            assert proof["digest"] == hashlib.sha256(message.encode()).hexdigest()
            status, response = check({"message": message + "!", "tag": tag})
            assert status == 200 and json.loads(response)["valid"] is False
            print("PASS native SHA-256, random token, and HMAC verification through Rune REST.")

        server = kms_server()
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            fixture_env = kms_environment(server) | {"AWS_REGION": "us-east-1",
                                                     "VECTRUNE_CRYPTO_KMS_KEY": KEY_ID,
                                                     "VECTRUNE_CRYPTO_PYTHON": sys.executable}
            with patch.dict(os.environ, fixture_env, clear=True):
                abi = Abi(library)
                with abi.create({"provider": "aws_kms", "kms_key_id": KEY_ID, "aws_region": "us-east-1"}) as producer:
                    envelope = abi.encrypt(producer, FIELDS)["result"]
            with serve(binary, folder, "kms_decrypt.rune", fixture_env, "open", {}, expected_status=503) as open_fields:
                status, response = open_fields(envelope)
                assert status == 200 and json.loads(response) == FIELDS, (status, response)
                print("PASS AWS KMS decryption through Rune REST with synthetic data.")
        finally:
            server.shutdown()
            thread.join()
            server.server_close()


if __name__ == "__main__":
    main()
