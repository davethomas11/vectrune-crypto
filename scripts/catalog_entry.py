"""Print an entry for the first manual Vectrune catalog submission."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    args = parser.parse_args()
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.tag):
        parser.error("expected a release tag such as v0.1.0")

    ref = f"refs/tags/{args.tag}"
    commit = subprocess.check_output(
        ["git", "rev-parse", "--verify", f"{ref}^{{commit}}"], cwd=ROOT, text=True,
    ).strip()
    manifest = tomllib.loads(subprocess.check_output(
        ["git", "show", f"{commit}:vectrune.toml"], cwd=ROOT, text=True,
    ))
    version = manifest["package"]["version"]
    if args.tag != f"v{version}":
        parser.error("tag and package version differ")

    repository = "https://github.com/davethomas11/vectrune-crypto"
    print(json.dumps({
        "id": "crypto",
        "name": "Vectrune Crypto",
        "summary": "Encrypt selected fields with local RSA or AWS KMS, decrypt KMS envelopes, and use SHA-256, secure tokens, and HMAC in native Rune REST apps.",
        "translations": {
            "es": "Cifra campos seleccionados con RSA local o AWS KMS, descifra sobres de KMS y usa SHA-256, tokens seguros y HMAC en apps REST nativas de Rune.",
            "fr": "Chiffrez des champs sélectionnés avec RSA local ou AWS KMS, déchiffrez les enveloppes KMS et utilisez SHA-256, des jetons sécurisés et HMAC dans les applications REST Rune natives.",
        },
        "kind": "native",
        "git": f"{repository}.git",
        "homepage": repository,
        "documentation": {
            "url": "https://davethomas11.github.io/vectrune-crypto/",
            "source": f"{repository}/blob/main/docs/usage.rune",
        },
        "default_version": version,
        "releases": [{
            "version": version,
            "tag": args.tag,
            "commit": commit,
            "url": f"{repository}/releases/tag/{args.tag}",
        }],
    }, indent=2))


if __name__ == "__main__":
    main()
