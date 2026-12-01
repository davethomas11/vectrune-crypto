"""Archive a built connector for GitHub Releases."""

import argparse
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import tomllib

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "x86_64-unknown-linux-gnu": "libvectrune_crypto.so",
    "aarch64-apple-darwin": "libvectrune_crypto.dylib",
    "x86_64-apple-darwin": "libvectrune_crypto.dylib",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS, required=True)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--tag")
    args = parser.parse_args()
    cargo = tomllib.loads((ROOT / "Cargo.toml").read_text())
    manifest = tomllib.loads((ROOT / "vectrune.toml").read_text())
    version = cargo["package"]["version"]
    if manifest["package"]["version"] != version or args.tag and args.tag != f"v{version}":
        parser.error("tag and manifest versions must match")
    if args.library.name != TARGETS[args.target] or not args.library.is_file():
        parser.error(f"expected a built {TARGETS[args.target]}")
    args.output.mkdir(parents=True, exist_ok=True)
    stem = f"vectrune-crypto-v{version}-{args.target}"
    with TemporaryDirectory() as tmp:
        bundle = Path(tmp) / stem
        bundle.mkdir()
        for path in ("README.md", "LICENSE", "requirements.txt", "vectrune.toml"):
            shutil.copy2(ROOT / path, bundle / path)
        shutil.copy2(args.library, bundle / args.library.name)
        shutil.copytree(ROOT / "examples", bundle / "examples")
        print(shutil.make_archive(str(args.output.resolve() / stem), "gztar", tmp, stem))


if __name__ == "__main__":
    main()
