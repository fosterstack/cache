# Dependencies

The release source includes a `vendor/` directory with every Go dependency the binary is built from, and the build uses only that code.

`dependency-provenance.json` at the repository root lists, for each module: its path, version, go.sum hash, the entry in the public Go checksum log, the upstream address, the upstream commit (for a pseudo-version) or tag (for a tagged version), and its licence. Each release carries a signed copy as `dependency-list.json`.

Each dependency is verified to be the same source the public checksum log records, from the stated upstream commit or tag.

This is not a review of the dependencies' code. We make no claim that anyone has reviewed that code.
