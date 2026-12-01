"""Private newline-delimited protocol for the vectrune-crypto native library."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import time

import aws_encryption_sdk
from aws_encryption_sdk.identifiers import (
    CommitmentPolicy, EncryptionKeyType, WrappingAlgorithm,
)
from aws_encryption_sdk.internal.crypto import WrappingKey
from aws_encryption_sdk.key_providers.raw import RawMasterKey, RawMasterKeyConfig
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


MAX_MESSAGE = 1024 * 1024
MAX_FIELDS = 64
MAX_PLAINTEXT = 64 * 1024
RSA_SPECS = {"RSA_2048", "RSA_3072", "RSA_4096"}
ENVELOPE_FORMAT = "aws-encryption-sdk"
CLIENT = aws_encryption_sdk.EncryptionSDKClient(
    commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT,
    max_encrypted_data_keys=1,
)


def b64(value):
    return base64.b64encode(value).decode("ascii")


def valid_text(value, limit=512):
    return isinstance(value, str) and 0 < len(value.encode("utf-8")) <= limit


def checked_context(value):
    if not isinstance(value, dict) or len(value) > 16 or any(
        not valid_text(key, 128) or not valid_text(item, 256) for key, item in value.items()
    ):
        raise ValueError("invalid encryption context")
    return value


def fingerprint(public_key):
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size not in (2048, 3072, 4096):
        raise ValueError("unsupported RSA key")
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def checked_fields(fields):
    if not isinstance(fields, dict) or not 1 <= len(fields) <= MAX_FIELDS:
        raise ValueError("expected selected fields")
    if any(not valid_text(name, 256) or not isinstance(value, str) for name, value in fields.items()):
        raise ValueError("expected string fields")
    return fields


class KmsClient:
    """Create the optional assumed-role client and renew it before expiration."""

    def __init__(self, settings):
        import boto3
        from botocore.config import Config

        self.session = boto3.Session(region_name=settings.get("aws_region"))
        self.config = Config(connect_timeout=3, read_timeout=4, retries={
            "mode": "standard", "total_max_attempts": 2,
        })
        self.role = settings.get("aws_role_arn")
        self.kms = None
        self.expiration = None
        self.sts = None

    def client(self):
        if self.kms is not None and (
            self.expiration is None
            or datetime.now(timezone.utc) + timedelta(minutes=2) < self.expiration
        ):
            return self.kms
        if self.role is None:
            self.kms = self.session.client("kms", config=self.config)
            return self.kms
        if self.sts is None:
            self.sts = self.session.client("sts", config=self.config)
        credentials = self.sts.assume_role(
            RoleArn=self.role, RoleSessionName="vectrune-crypto",
        )["Credentials"]
        self.kms = self.session.client(
            "kms", config=self.config,
            aws_access_key_id=credentials["AccessKeyId"],
            aws_secret_access_key=credentials["SecretAccessKey"],
            aws_session_token=credentials["SessionToken"],
        )
        self.expiration = credentials["Expiration"]
        return self.kms


class Cryptographer:
    def __init__(self, settings):
        common = {"provider", "key_namespace", "key_name", "encryption_context"}
        self.provider = settings.get("provider")
        self.namespace = settings.get("key_namespace", "vectrune.crypto")
        self.name = settings.get("key_name")
        if not valid_text(self.namespace, 128) or (
            self.name is not None and not valid_text(self.name, 256)
        ):
            raise ValueError("invalid key identity")
        if self.namespace == "aws-kms":
            raise ValueError("reserved key namespace")
        self.context = checked_context(settings.get("encryption_context", {}))
        self.active = None
        self.expires = 0

        if self.provider == "local":
            if set(settings) - (common | {"public_key_file"}):
                raise ValueError("invalid local configuration")
            self.public_key_file = Path(settings["public_key_file"])
            self.local_key()  # Detect missing or malformed keys at startup.
        elif self.provider == "aws_kms":
            kms_settings = {
                "kms_key_id", "aws_region", "aws_role_arn", "key_pair_spec",
                "rotation_seconds", "kms_encryption_context",
            }
            if set(settings) - (common | kms_settings):
                raise ValueError("invalid KMS configuration")
            self.kms_key_id = settings["kms_key_id"]
            self.pair_spec = settings.get("key_pair_spec", "RSA_2048")
            self.rotation = settings.get("rotation_seconds", 900)
            self.kms_context = checked_context(settings.get("kms_encryption_context", {}))
            if (
                not valid_text(self.kms_key_id)
                or self.pair_spec not in RSA_SPECS
                or type(self.rotation) is not int
                or not 1 <= self.rotation <= 86400
                or any(name in settings and not valid_text(settings[name])
                       for name in ("aws_region", "aws_role_arn"))
            ):
                raise ValueError("invalid KMS configuration")
            self.kms = KmsClient(settings)
        else:
            raise ValueError("invalid provider")

    def local_key(self):
        with self.public_key_file.open("rb") as stream:
            pem = stream.read(65537)
        if len(pem) > 65536:
            raise ValueError("invalid public key")
        return self.materials(serialization.load_pem_public_key(pem))

    def master_key(self, key_name, pem, key_type):
        return RawMasterKey(config=RawMasterKeyConfig(
            provider_id=self.namespace,
            key_id=key_name.encode("utf-8"),
            wrapping_key=WrappingKey(
                wrapping_algorithm=WrappingAlgorithm.RSA_OAEP_SHA256_MGF1,
                wrapping_key=pem,
                wrapping_key_type=key_type,
            ),
        ))

    def materials(self, public_key, kms=None):
        key_id = fingerprint(public_key)
        key_name = self.name or key_id
        pem = public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        key = self.master_key(key_name, pem, EncryptionKeyType.PUBLIC)
        metadata = {"keyId": key_id, "keyNamespace": self.namespace, "keyName": key_name}
        if kms is not None:
            metadata["kms"] = kms
        return key, metadata

    def active_key(self):
        if self.provider == "local":
            return self.local_key()
        if self.active is not None and time.monotonic() < self.expires:
            return self.active
        result = self.kms.client().generate_data_key_pair_without_plaintext(
            KeyId=self.kms_key_id,
            KeyPairSpec=self.pair_spec,
            EncryptionContext=self.kms_context,
        )
        wrapped_key = result["PrivateKeyCiphertextBlob"]
        if not wrapped_key or len(wrapped_key) > 65536 or not valid_text(result["KeyId"]):
            raise ValueError("invalid KMS response")
        self.active = self.materials(serialization.load_der_public_key(result["PublicKey"]), {
            "keyId": result["KeyId"],
            "wrappedPrivateKey": b64(wrapped_key),
            "encryptionContext": self.kms_context,
        })
        self.expires = time.monotonic() + self.rotation
        return self.active

    def encrypt(self, fields):
        encoded = {name: value.encode("utf-8") for name, value in checked_fields(fields).items()}
        if sum(map(len, encoded.values())) > MAX_PLAINTEXT:
            raise ValueError("too much plaintext")
        master_key, metadata = self.active_key()
        ciphertext = {}
        for name, value in encoded.items():
            envelope, _ = CLIENT.encrypt(
                source=value, key_provider=master_key, encryption_context=self.context,
            )
            ciphertext[name] = b64(envelope)
        return {"format": ENVELOPE_FORMAT, **metadata, "fields": ciphertext}

    def decrypt(self, envelope):
        if self.provider != "aws_kms" or envelope.get("format") != ENVELOPE_FORMAT:
            raise ValueError("expected a KMS envelope")
        key_id = envelope["keyId"]
        key_name = envelope["keyName"]
        if (not isinstance(key_id, str) or not re.fullmatch(r"[a-f0-9]{64}", key_id)
                or envelope.get("keyNamespace") != self.namespace or key_name != (self.name or key_id)):
            raise ValueError("unexpected envelope key identity")
        kms = envelope["kms"]
        if not isinstance(kms, dict) or not valid_text(kms.get("keyId")):
            raise ValueError("invalid KMS metadata")
        kms_context = checked_context(kms["encryptionContext"])
        if kms_context != self.kms_context:
            raise ValueError("unexpected KMS context")
        wrapped = base64.b64decode(kms["wrappedPrivateKey"], validate=True)
        if not 1 <= len(wrapped) <= 6144:
            raise ValueError("invalid wrapped private key")
        ciphertext = {name: base64.b64decode(value, validate=True)
                      for name, value in checked_fields(envelope["fields"]).items()}
        if any(not value for value in ciphertext.values()):
            raise ValueError("invalid field ciphertext")

        response = self.kms.client().decrypt(
            KeyId=self.kms_key_id, CiphertextBlob=wrapped, EncryptionContext=kms_context,
        )
        if response["KeyId"] != kms["keyId"]:
            raise ValueError("unexpected KMS key identity")
        private = serialization.load_der_private_key(response["Plaintext"], password=None)
        if not isinstance(private, rsa.RSAPrivateKey) or fingerprint(private.public_key()) != key_id:
            raise ValueError("unexpected RSA key")
        pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        master_key = self.master_key(key_name, pem, EncryptionKeyType.PRIVATE)
        fields = {}
        size = 0
        for name, value in ciphertext.items():
            plaintext, header = CLIENT.decrypt(source=value, key_provider=master_key)
            context = dict(header.encryption_context)
            context.pop("aws-crypto-public-key", None)  # AWS Encryption SDK signing metadata.
            size += len(plaintext)
            if context != self.context or size > MAX_PLAINTEXT:
                raise ValueError("unexpected message context or size")
            fields[name] = plaintext.decode("utf-8")
        return fields


def read_message():
    line = sys.stdin.buffer.readline(MAX_MESSAGE + 1)
    if not line:
        return None
    if len(line) > MAX_MESSAGE or not line.endswith(b"\n"):
        raise ValueError("invalid worker protocol frame")
    return json.loads(line)


def reply(value):
    data = json.dumps(value, separators=(",", ":")).encode("utf-8")
    if len(data) >= MAX_MESSAGE:
        data = b'{"ok":false}'
    sys.stdout.buffer.write(data + b"\n")
    sys.stdout.buffer.flush()


def main():
    try:
        settings = read_message()
        if settings is None:
            return
        cryptographer = Cryptographer(settings)
    except Exception:
        reply({"ok": False})
        return
    reply({"ok": True})
    while True:
        try:
            request = read_message()
        except (ValueError, UnicodeError):
            reply({"ok": False})
            return
        if request is None:
            return
        try:
            if request["operation"] == "encrypt":
                result = cryptographer.encrypt(request["payload"])
            elif request["operation"] == "decrypt":
                result = cryptographer.decrypt(request["payload"])
            else:
                raise ValueError("unknown operation")
        except Exception:
            # The worker protocol and diagnostics never echo fields or SDK errors.
            reply({"ok": False})
        else:
            reply({"ok": True, "result": result})


if __name__ == "__main__":
    main()
