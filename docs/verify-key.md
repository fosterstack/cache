# Check the release key

FosterStack Cache is a self-hosted remote build cache for Gradle and Maven ([README](../README.md)). We sign every release with our release key. Every release key is signed by one root key, which we keep offline. Check the key before you trust a signature made with it.

You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) and [jq](https://jqlang.org/download/). Our repository is [github.com/fosterstack/cache](https://github.com/fosterstack/cache). Each release's files, its release assets, are on its page under [Releases](https://github.com/fosterstack/cache/releases).

1. Fetch `release-key-root.pub` from the repository at the release tag: `.github/policy/release-key-root.pub`.
2. Download `release-key-manifest.json` and `release-key-manifest.sig` from the release assets.

```sh
cosign verify-blob --key release-key-root.pub --signature release-key-manifest.sig --insecure-ignore-tlog release-key-manifest.json
jq -r .public_key release-key-manifest.json > release.rsa.pub
```

Run the second command only if the first prints Verified OK. The second command writes the release key, `release.rsa.pub`, from the manifest. If the first command prints anything else, do not trust the key or any file signed with it, and tell us privately ([SECURITY.md](../SECURITY.md#reporting-a-vulnerability)).

The first command has `--insecure-ignore-tlog` because the root key is kept offline, so its signature has no entry in Rekor, the open log that holds our other signatures. This is expected.

The manifest is a short JSON file you can read in any text editor. Its times are in UTC, written like 2026-11-28T00:00:00Z.

Check `valid_from` and `valid_to` in the manifest against the current time. Stop if the current time is at or after `valid_to` (`valid_to` is optional) or before `valid_from`, whatever the release's publish date. In that case, do not trust this key or any file signed with it.

The newest manifest and its signature for the same `key_id` are among the release assets. Verify them the same way as the first. Stop if the manifest has a `revoked_at` that is at or before the current time.
