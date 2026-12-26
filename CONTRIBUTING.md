# Contributing to async-snmp

Before proposing a feature or changing a public guarantee, read the
[design principles](ARCHITECTURE.md). Describe the caller's need, the
behavior they can rely on and the responsibilities they retain.

## Set up your development environment

1. Fork and clone the repository.
2. Install Rust 1.96 or later with [rustup](https://rustup.rs/).
3. Install the toolchains and components used by continuous integration:

   ```bash
   rustup toolchain install stable --component clippy
   rustup toolchain install nightly --component rustfmt
   ```

4. Run the default test suite:

   ```bash
   cargo test --locked
   ```

## Format and lint the code

Format code before committing:

```bash
cargo +nightly fmt --all
```

Verify formatting and run Clippy with all features:

```bash
cargo +nightly fmt --all --check
cargo clippy --locked --all-targets --all-features -- -D warnings
```

## Run tests

Run the full test suite:

```bash
cargo test --locked --all-features
cargo check --locked --all-features --all-targets
```

Test the AWS-LC FIPS backend without the default RustCrypto backend:

```bash
cargo test --locked --no-default-features --features agent,crypto-fips
```

The cryptographic backend features are additive. The full test suite enables
both providers and tests explicit provider selection.

The interoperability tests require Docker and the local net-snmp test image:

```bash
docker build -t async-snmp-test:latest tests/containers/snmpd/
cargo test --locked --test interop --all-features -- --ignored
```

The listener interoperability suite uses local net-snmp command-line tools
(`snmpget`, `snmpgetnext`, `snmpbulkget`, `snmpset`, `snmptrap`, and `snmpinform`).
It tests UDP/TCP command handling and notification reception with isolated client
configuration and ephemeral loopback listeners:

```bash
cargo test --locked --test net_snmp_cli --all-features -- --ignored
```

Missing tools produce an explicit skip message; use `--nocapture` to display it.

## Build the documentation

Test, build, and open the documentation:

```bash
cargo test --locked --doc --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked --all-features --no-deps
cargo doc --locked --all-features --no-deps --open
```

## Prepare a pull request

- Focus each pull request on one feature or fix.
- Add tests for new functionality and bug fixes.
- Update affected documentation and examples.
- Run the relevant checks before requesting review.
- Follow the existing code style and patterns.

## Report an issue

Include the following information in a bug report:

- Rust version from `rustc --version`.
- Operating system and version.
- Minimal reproduction case.
- Expected and actual behavior.

## Publish a release

For maintainers of `lukeod/async-snmp`. Pushing a version tag starts
[the release workflow](.github/workflows/release.yml).

1. Update the package version, both lockfiles and the dated entry in
   `CHANGELOG.md`. Commit on `main` and push the branch first.
2. Wait for the `CI` workflow on that push to succeed. In a clean checkout
   of the release commit, run the checks below with an authenticated GitHub
   CLI and `jq`. Review the printed notes before tagging.

   ```bash
   git fetch origin main
   tag="v$(cargo metadata --locked --no-deps --format-version 1 | jq -r '.packages[] | select(.name == "async-snmp") | .version')"
   bash .github/check-release.sh "$tag"
   cargo publish --dry-run --locked
   ```

3. Once both checks pass, tag the checked commit and push only that tag.

   ```bash
   git tag "$tag" HEAD
   git push origin "refs/tags/$tag"
   ```

4. Check the Release run, the version on [crates.io](https://crates.io/crates/async-snmp)
   and the [GitHub release](https://github.com/lukeod/async-snmp/releases).
   Verify the downloaded crate's `.cargo_vcs_info.json` identifies the tagged
   commit and the GitHub release is immutable.

The crates.io trusted publisher must match the repository, workflow filename
`release.yml` and GitHub environment `release`. Only the publishing job can
request an OIDC token. If a job fails, fix the cause and rerun failed jobs
for the same tag. If crates.io already accepted the version, verify it and
finish only the GitHub release. For code changes, publish a new version.
Never move or reuse a version tag.

## License

Contributions use the project's dual MIT or Apache-2.0 license.
