# Vectrune Crypto

Encrypt selected fields from a native Vectrune REST app. The add-on provides
the same `crypto.encrypt` command with a local RSA public key or an
AWS KMS-backed RSA data key pair. Both providers use the AWS Encryption SDK
envelope format.

The add-on also provides native SHA-256 fingerprints, secure random tokens,
HMAC-SHA256, and AWS KMS envelope decryption.

[Usage guide](https://davethomas11.github.io/vectrune-crypto/) ·
[Release downloads](https://github.com/davethomas11/vectrune-crypto/releases)

## Install

Use Vectrune 0.3.14 or newer on macOS or Linux. Download the release archive
for your platform, verify its SHA-256 checksum, and extract it. Field
encryption and decryption use a Python 3.11+ virtual environment with the
archive's requirements. The `python` setting selects that interpreter.
The native primitives skip the Python setup. On Intel macOS, installing
`cryptography` requires its [source build prerequisites](https://cryptography.io/en/latest/installation/#building-cryptography-on-macos).

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r /path/to/release/requirements.txt

vectrune deps add https://github.com/davethomas11/vectrune-crypto.git --name crypto --tag v0.2.0
vectrune deps update
vectrune native approve crypto /path/to/release/libvectrune_crypto.dylib
```

Use `libvectrune_crypto.so` on Linux. Approval is project-scoped. Confirm that
you trust the matching library and Python environment. For script-driven
approval pass the reviewed library digest with `--sha256`. The package
never installs Python packages or fetches code during a request.

## Native primitives

Declare an empty `@Crypto/tools` section for fingerprints and tokens. An
HMAC binding loads a secret file once when the app starts. The file contains
16–1024 raw bytes, including any trailing newline. Generate a 32-byte key
with `openssl rand -out hmac.key 32` and make it readable only by the app
account. Restart the app after replacing it. These operations run without
Python or AWS credentials.

```rune
@Crypto/tools

@Crypto/signingKey
key_file = $VECTRUNE_CRYPTO_HMAC_KEY$

# Inside a route run block:
digest = crypto.sha256 tools message
size = 32
token = crypto.random_token tools size
tag = crypto.hmac_sha256 signingKey message
proof = { message: message, tag: suppliedTag }
valid = crypto.verify_hmac_sha256 signingKey proof
```

SHA-256 and HMAC return lowercase hex for the exact UTF-8 string. HMAC
verification returns `false` for a mismatch or malformed hex tag. The token
size is an integer from 16 to 256 bytes of OS randomness, returned as unpadded
base64url. [Try the loopback example](examples/primitives.rune).

## Local provider

Generate an RSA key pair for the example. Give the producer the public key.
Keep the private key with the party that decrypts the result.

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out example-private.pem
openssl pkey -in example-private.pem -pubout -out example-public.pem

export VECTRUNE_CRYPTO_PYTHON="$PWD/.venv/bin/python"
export VECTRUNE_CRYPTO_PUBLIC_KEY="$PWD/example-public.pem"
cp /path/to/release/examples/encrypt.rune ./encrypt.rune
vectrune encrypt.rune
```

Send a synthetic request to the loopback example.

```sh
curl -fsS http://127.0.0.1:3013/seal -H 'Content-Type: application/json' \
  -d '{"label":"Sample instrument","note":"Synthetic data"}'
```

In a route, pass an object containing only the string fields to encrypt.

```rune
@Cryptographer/samples
provider = local
python = $VECTRUNE_CRYPTO_PYTHON$
public_key_file = $VECTRUNE_CRYPTO_PUBLIC_KEY$

# Inside a route run block:
envelope = crypto.encrypt samples selected
```

The local provider reads its public PEM file on each call. Replace the file
atomically to rotate it. The key ID is the SHA-256 fingerprint of its
DER-encoded public key. Keep the prior private key for earlier envelopes.

## AWS KMS provider

```rune
@Cryptographer/samples
provider = aws_kms
python = $VECTRUNE_CRYPTO_PYTHON$
kms_key_id = $SAMPLE_KMS_KEY_ID$
aws_region = $AWS_REGION$
rotation_seconds = 900
```

The worker uses the AWS SDK credential chain. Set `aws_role_arn` when a
binding needs to assume a role. The caller needs permission to assume that
role, and the producer identity needs
`kms:GenerateDataKeyPairWithoutPlaintext` on the specified symmetric KMS
wrapping key. The provider generates an RSA data key pair on first
encryption and refreshes it at the configured interval. It encrypts fields
locally with the public key between rotations. An expired key is not reused
when rotation fails. Use `key_pair_spec` to select `RSA_2048` (default),
`RSA_3072`, or `RSA_4096`. The rotation interval is 1–86,400 seconds.

## Result and decryption

The result contains `format`, `keyId`, `keyNamespace`, `keyName` and
`fields`. Each field is an individually encrypted, base64-encoded
AWS Encryption SDK envelope. The optional `key_namespace` and `key_name`
settings select the raw RSA wrapping-key labels that the decryptor must
match. The defaults are `vectrune.crypto` and the public-key fingerprint.

The KMS provider also emits `kms.keyId`, `kms.wrappedPrivateKey`, and
`kms.encryptionContext`. The consumer calls KMS Decrypt with the wrapped
private key and its original KMS encryption context, then uses the
matching raw RSA key with the AWS Encryption SDK. The producer never
receives plaintext private key bytes. `encryption_context` controls
message metadata, while `kms_encryption_context` controls the wrapping of
the generated private key. Context values are visible metadata.

### Decrypt with AWS KMS

Pass the complete envelope into `crypto.decrypt` on an `aws_kms` binding.
It returns the original field map. Configure your consumer with the KMS
wrapping key, the producer's `key_namespace` and `key_name` if customized,
and the same `encryption_context` and `kms_encryption_context`. Keep those
settings alongside historical records if the producer configuration changes.

```rune
fields = crypto.decrypt consumer envelope
```

The consumer identity needs `kms:Decrypt` on the configured wrapping key.
KMS unwraps the private key once per call. The Python worker checks the
key fingerprint and authenticates each field with the Encryption SDK before
returning any plaintext. A deployment can grant generation permission to
the producer and decryption permission to a separate consumer identity.
The existing envelope authenticates each field's ciphertext. Keep the outer
record, including the field names, in a trusted or separately authenticated
channel. The [loopback example](examples/kms_decrypt.rune) is for isolated demos.

Workers handle up to 64 string fields or 64 KiB of UTF-8 plaintext per
call. A rejected operation returns a failed native outcome (HTTP 503 in
REST). A timeout or broken worker fails subsequent requests for that
binding until restart. Set `worker_timeout_ms` to change the default of
20,000 ms (supported range 1,000–60,000). The worker processes one request
at a time and does not log plaintext or return SDK errors.

## Development and verification

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked

mvn -q -f tests/java/pom.xml dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
VECTRUNE_CRYPTO_JAVA_CLASSPATH="$(cat tests/java/target/classpath.txt)" \
  .venv/bin/python -m unittest discover -s tests -v
```

Tests create synthetic keys and exercise both providers through the native
ABI. The KMS test uses a loopback AWS API fixture and synthetic credentials.
The Java test decrypts provider output using the AWS Encryption SDK and
generates an HMAC tag for native verification. The suite requires no AWS
account. See [catalog submission](docs/catalog.md)
for the first-listing checklist.
