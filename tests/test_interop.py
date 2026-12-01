"""Exercise the native ABI and, when configured, read envelopes with Java."""

from base64 import b64decode, b64encode
from contextlib import contextmanager
import ctypes
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


ROOT = Path(__file__).resolve().parents[1]
LIBRARY = Path(os.environ.get("VECTRUNE_CRYPTO_LIBRARY", ROOT / "target/debug" /
                              ("libvectrune_crypto.dylib" if sys.platform == "darwin" else "libvectrune_crypto.so")))
KEY_ID = "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000001"
ROLE = "arn:aws:iam::123456789012:role/synthetic-example"
CONTEXT = {"purpose": "synthetic-check"}
FIELDS = {"label": "Sample instrument", "note": "Synthetic data: café"}


class Buffer(ctypes.Structure):
    _fields_ = [("data", ctypes.c_void_p), ("len", ctypes.c_size_t)]


class Abi:
    def __init__(self, library=LIBRARY):
        self.library = ctypes.CDLL(str(library.resolve()))
        self.library.vectrune_extension_abi_version.restype = ctypes.c_uint32
        self.library.vectrune_extension_create.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(Buffer),
        ]
        self.library.vectrune_extension_invoke.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(Buffer),
        ]
        self.library.vectrune_extension_free.argtypes = [Buffer]
        self.library.vectrune_extension_free.restype = None
        self.library.vectrune_extension_destroy.argtypes = [ctypes.c_void_p]
        self.library.vectrune_extension_destroy.restype = None

    def decode(self, buffer):
        try:
            return json.loads(ctypes.string_at(buffer.data, buffer.len))
        finally:
            self.library.vectrune_extension_free(buffer)

    @contextmanager
    def create(self, settings=None, *, crypto=None):
        data = {} if settings is None else {"cryptographer": {"python": sys.executable, **settings}}
        if crypto is not None:
            data["crypto"] = crypto
        body = json.dumps(data).encode()
        instance = ctypes.c_void_p()
        buffer = Buffer()
        status = self.library.vectrune_extension_create(body, len(body), ctypes.byref(instance), ctypes.byref(buffer))
        reply = self.decode(buffer)
        if status:
            raise RuntimeError(reply)
        try:
            yield instance
        finally:
            self.library.vectrune_extension_destroy(instance)

    def invoke(self, instance, action, payload):
        buffer = Buffer()
        request = json.dumps({"version": 1, "action": action, "input": payload}).encode()
        status = self.library.vectrune_extension_invoke(instance, request, len(request), ctypes.byref(buffer))
        result = self.decode(buffer)
        if status:
            raise RuntimeError(result)
        return result

    def execute(self, instance, action, payload):
        return self.invoke(instance, "extension.execute", {"action": f"crypto.{action}", "input": payload})

    def encrypt(self, instance, fields):
        return self.execute(instance, "encrypt", fields)


def key_pair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    )
    public = key.public_key()
    return private, public


def kms_server():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def response(self, body, content_type, status=200):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            request = self.rfile.read(int(self.headers["Content-Length"]))
            if self.headers.get("X-Amz-Target"):
                payload = json.loads(request)
                operation = self.headers["X-Amz-Target"]
                requests = self.server.decrypt_requests if operation == "TrentService.Decrypt" else self.server.kms_requests
                requests.append((payload, self.headers.get("X-Amz-Security-Token")))
                if self.server.reject:
                    self.response(b'{"__type":"AccessDeniedException"}', "application/x-amz-json-1.1", 400)
                    return
                if operation == "TrentService.Decrypt":
                    self.decrypt(payload)
                    return
                if operation != "TrentService.GenerateDataKeyPairWithoutPlaintext":
                    self.response(b'{"message":"unexpected KMS operation"}', "application/x-amz-json-1.1", 400)
                    return
                private, public = key_pair()
                public = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
                nonce = os.urandom(12)
                context = json.dumps(payload["EncryptionContext"], sort_keys=True).encode()
                wrapped = nonce + self.server.wrap.encrypt(nonce, private, context)
                result = {"KeyId": KEY_ID, "KeyPairSpec": "RSA_2048",
                          "PublicKey": b64encode(public).decode(),
                          "PrivateKeyCiphertextBlob": b64encode(wrapped).decode()}
                self.response(json.dumps(result).encode(), "application/x-amz-json-1.1")
                return

            self.server.sts_requests.append(parse_qs(request.decode()))
            expires = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            body = f"""<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
              <AssumeRoleResult><Credentials>
                <AccessKeyId>FAKEACCESSKEYID1234</AccessKeyId>
                <SecretAccessKey>fakeSyntheticSecretAccessKey</SecretAccessKey>
                <SessionToken>synthetic-session-token</SessionToken>
                <Expiration>{expires}</Expiration>
              </Credentials></AssumeRoleResult>
            </AssumeRoleResponse>"""
            self.response(body.encode(), "text/xml")

        def decrypt(self, payload):
            wrapped = b64decode(payload["CiphertextBlob"])
            context = json.dumps(payload["EncryptionContext"], sort_keys=True).encode()
            try:
                if payload["KeyId"] != KEY_ID:
                    raise InvalidTag
                private = self.server.wrap.decrypt(wrapped[:12], wrapped[12:], context)
            except InvalidTag:
                self.response(b'{"__type":"InvalidCiphertextException"}', "application/x-amz-json-1.1", 400)
                return
            result = {"KeyId": KEY_ID, "Plaintext": b64encode(private).decode()}
            self.response(json.dumps(result).encode(), "application/x-amz-json-1.1")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.kms_requests = []
    server.decrypt_requests = []
    server.sts_requests = []
    server.wrap = AESGCM(AESGCM.generate_key(bit_length=256))
    server.reject = False
    return server


def kms_environment(server):
    endpoint = f"http://127.0.0.1:{server.server_port}"
    return {name: value for name, value in os.environ.items() if not name.startswith("AWS_")} | {
        "AWS_ENDPOINT_URL_KMS": endpoint,
        "AWS_ENDPOINT_URL_STS": endpoint,
        "AWS_ACCESS_KEY_ID": "synthetic-origin",
        "AWS_SECRET_ACCESS_KEY": "synthetic-origin-secret",
        "AWS_SESSION_TOKEN": "",
        "AWS_CONFIG_FILE": os.devnull,
        "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "false",
        "NO_PROXY": "127.0.0.1",
    }


class Interop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.abi = Abi()
        cls.java_classpath = os.environ.get("VECTRUNE_CRYPTO_JAVA_CLASSPATH")

    def java_decrypt(self, private, envelope):
        if not self.java_classpath:
            return
        with TemporaryDirectory(prefix="synthetic-crypto-") as directory:
            path = Path(directory) / "test-private.pkcs8"
            path.write_bytes(private)
            for name, expected in FIELDS.items():
                result = subprocess.run(
                    ["java", "-cp", self.java_classpath, ROOT / "tests/java/Decrypt.java",
                     path, envelope["keyNamespace"], envelope["keyName"]],
                    input=envelope["fields"][name].encode(), capture_output=True, timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(result.stdout.decode(), expected)

    def test_descriptor_can_be_created_without_python_configuration(self):
        self.assertEqual(self.abi.library.vectrune_extension_abi_version(), 1)
        with self.abi.create() as instance:
            descriptor = self.abi.invoke(instance, "extension.describe", None)
            self.assertEqual(descriptor, {
                "version": 1, "owner": "crypto", "execution": 1,
                "sections": ["Cryptographer", "Crypto"],
                "actions": ["crypto.encrypt", "crypto.decrypt", "crypto.sha256", "crypto.random_token",
                            "crypto.hmac_sha256", "crypto.verify_hmac_sha256"],
            })

    def test_native_primitives_and_java_hmac(self):
        with self.abi.create(crypto={}) as instance:
            sha = self.abi.execute(instance, "sha256", FIELDS["note"])
            self.assertEqual(sha["result"], hashlib.sha256(FIELDS["note"].encode()).hexdigest())
            one = self.abi.execute(instance, "random_token", 32.0)["result"]
            two = self.abi.execute(instance, "random_token", 32)["result"]
            self.assertRegex(one, r"^[A-Za-z0-9_-]{43}$")
            self.assertNotEqual(one, two)
            self.assertEqual(self.abi.execute(instance, "random_token", 32.5), {"outcome": "failed"})
            self.assertEqual(self.abi.execute(instance, "hmac_sha256", "sample"), {"outcome": "failed"})

        key = bytes(range(32))
        message = FIELDS["note"]
        with TemporaryDirectory() as directory:
            path = Path(directory) / "key"
            path.write_bytes(key)
            expected = hmac.digest(key, message.encode(), "sha256").hex()
            if self.java_classpath:
                result = subprocess.run(["java", ROOT / "tests/java/Sign.java", path],
                                        input=message.encode(), capture_output=True, timeout=30, check=True)
                self.assertEqual(result.stdout.decode(), expected)
                expected = result.stdout.decode()
            with self.abi.create(crypto={"key_file": str(path)}) as instance:
                self.assertEqual(self.abi.execute(instance, "hmac_sha256", message)["result"], expected)
                for body, tag, valid in [(message, expected, True), (message + "!", expected, False),
                                         (message, "bad tag", False)]:
                    reply = self.abi.execute(instance, "verify_hmac_sha256", {"message": body, "tag": tag})
                    self.assertEqual(reply, {"outcome": "acknowledged", "result": valid})

    def test_local_provider_envelopes_and_rotation(self):
        with TemporaryDirectory() as directory:
            pem = Path(directory) / "public.pem"
            private, public = key_pair()
            pem.write_bytes(public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            with self.abi.create({"provider": "local", "public_key_file": str(pem),
                                  "encryption_context": CONTEXT}) as instance:
                self.assertEqual(self.abi.encrypt(instance, {"invalid": 1}), {"outcome": "failed"})
                oversized = {"note": "x" * (1024 * 1024)}
                self.assertEqual(self.abi.encrypt(instance, oversized), {"outcome": "failed"})
                result = self.abi.encrypt(instance, FIELDS)
                self.assertEqual(result["outcome"], "acknowledged")
                first = result["result"]
                self.assertEqual(first["format"], "aws-encryption-sdk")
                self.assertEqual(first["keyNamespace"], "vectrune.crypto")
                self.assertNotIn("kms", first)
                self.java_decrypt(private, first)
                private, public = key_pair()
                pem.write_bytes(public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
                second = self.abi.encrypt(instance, FIELDS)["result"]
                self.assertNotEqual(first["keyId"], second["keyId"])
                self.java_decrypt(private, second)

    def test_kms_provider_assumes_role_rotates_and_preserves_key_metadata(self):
        server = kms_server()
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch.dict(os.environ, kms_environment(server), clear=True):
                with self.abi.create({
                    "provider": "aws_kms", "kms_key_id": KEY_ID, "aws_region": "us-east-1",
                    "aws_role_arn": ROLE, "key_name": "synthetic-field-key",
                    "encryption_context": CONTEXT, "kms_encryption_context": CONTEXT, "rotation_seconds": 1,
                }) as instance:
                    self.assertEqual(self.abi.encrypt(instance, {"invalid": []}), {"outcome": "failed"})
                    self.assertEqual(server.kms_requests, [])
                    first = self.abi.encrypt(instance, FIELDS)["result"]
                    second = self.abi.encrypt(instance, FIELDS)["result"]
                    self.assertEqual(first["keyId"], second["keyId"])
                    self.assertNotEqual(first["fields"], second["fields"])
                    self.assertEqual(len(server.sts_requests), 1)
                    self.assertEqual(server.sts_requests[0]["RoleArn"], [ROLE])
                    self.assertEqual(server.kms_requests, [(
                        {"KeyId": KEY_ID, "KeyPairSpec": "RSA_2048", "EncryptionContext": CONTEXT},
                        "synthetic-session-token",
                    )])
                    self.assertEqual(first["kms"]["keyId"], KEY_ID)
                    self.assertEqual(first["kms"]["encryptionContext"], CONTEXT)
                    self.assertEqual(first["keyName"], "synthetic-field-key")
                    wrapped = b64decode(first["kms"]["wrappedPrivateKey"], validate=True)
                    context = json.dumps(CONTEXT, sort_keys=True).encode()
                    private = server.wrap.decrypt(wrapped[:12], wrapped[12:], context)
                    self.java_decrypt(private, first)
                    time.sleep(1.05)
                    third = self.abi.encrypt(instance, FIELDS)["result"]
                    self.assertNotEqual(first["keyId"], third["keyId"])
                    self.assertEqual(len(server.kms_requests), 2)
                    with self.abi.create({
                        "provider": "aws_kms", "kms_key_id": KEY_ID, "aws_region": "us-east-1",
                        "key_name": "synthetic-field-key", "encryption_context": CONTEXT,
                        "kms_encryption_context": CONTEXT,
                    }) as consumer:
                        envelope = {**first, "kms": {**first["kms"], "encryptionContext": {}}}
                        self.assertEqual(self.abi.execute(consumer, "decrypt", envelope), {"outcome": "failed"})
                        self.assertEqual(server.decrypt_requests, [])
                        response = self.abi.execute(consumer, "decrypt", first)
                        self.assertEqual(response, {"outcome": "acknowledged", "result": FIELDS})
                        self.assertEqual(server.decrypt_requests, [({
                            "KeyId": KEY_ID, "CiphertextBlob": first["kms"]["wrappedPrivateKey"],
                            "EncryptionContext": CONTEXT,
                        }, None)])
                        damaged = {**first, "fields": {**first["fields"], "note": "eA=="}}
                        self.assertEqual(self.abi.execute(consumer, "decrypt", damaged), {"outcome": "failed"})
                        mismatched = {**first, "kms": {**first["kms"], "keyId": "untrusted-key"}}
                        self.assertEqual(self.abi.execute(consumer, "decrypt", mismatched), {"outcome": "failed"})
                        self.assertEqual(server.decrypt_requests[-1][0]["KeyId"], KEY_ID)
                        self.assertEqual(self.abi.execute(consumer, "decrypt", third)["result"], FIELDS)
                    server.reject = True
                    time.sleep(1.05)
                    self.assertEqual(self.abi.encrypt(instance, FIELDS), {"outcome": "failed"})
                server.reject = False
                with self.abi.create({
                    "provider": "aws_kms", "kms_key_id": KEY_ID, "aws_region": "us-east-1",
                    "encryption_context": CONTEXT,
                }) as instance:
                    self.assertEqual(self.abi.encrypt(instance, FIELDS)["outcome"], "acknowledged")
                    self.assertEqual(len(server.sts_requests), 1)
                    self.assertIsNone(server.kms_requests[-1][1])
        finally:
            server.shutdown()
            thread.join()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
