# Catalog submission

Package ID `crypto`, kind `native`. The first listing follows the
[Vectrune catalog protocol](https://vectrune.com/artifacts/protocol.md).

- Publish the release with verified native archives and `SHA256SUMS`.
- Publish the rendered [usage guide](https://davethomas11.github.io/vectrune-crypto/)
  from [docs/usage.rune](https://github.com/davethomas11/vectrune-crypto/blob/main/docs/usage.rune).
- Add the generated entry to the catalog through a manual review pull request.
  Run `python3 scripts/catalog_entry.py v0.2.0` from a clone containing the
  release tag to print the entry with the resolved commit SHA.
