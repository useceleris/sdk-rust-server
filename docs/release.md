# Releasing `useceleris-server`

The **Release** workflow publishes the crate to crates.io with crates.io trusted publishing. The workflow gets a short-lived crates.io token only after a reviewer approves the `release` environment. No crates.io token is kept in the repository, in GitHub secrets, or on a developer machine. Do not run `cargo publish` by hand.

## One-time setup

The crate `useceleris-server` on crates.io has a GitHub trusted publisher with these values:

| Setting | Value |
| --- | --- |
| Owner | `useceleris` |
| Repository | `sdk-rust-server` |
| Workflow | `release.yml` |
| Environment | `release` |

The repository also has:

- a protected `release` branch, which holds the reviewed source of each release;
- a `release` environment with a required reviewer.

## Prepare a release

1. Publish the client version that this crate needs. See `docs/release.md` in `sdk-rust-client`.
2. Make sure that `main` has the changes and that its CI passes.
3. Make a `release-prep/x.y.z` branch from `main`.
4. Set the final `x.y.z` version in `Cargo.toml`, three numbers without a suffix. Set the `useceleris-client` requirement to the published client version. Without a `.cargo/config.toml` patch, run `cargo update -p useceleris-client` and `cargo check`, so that `Cargo.lock` has both versions.
5. Open a pull request from `release-prep/x.y.z` into `release`. Merge it after review.

## Release

1. In GitHub Actions, open **Release**. Click **Run workflow** and select the `release` branch. On any other branch, the workflow skips all jobs.
2. The workflow:
   - checks that the version is final, and that it is not on crates.io and not tagged;
   - checks that the client version in `Cargo.lock` is on crates.io;
   - runs `make check` on Rust 1.88 and on stable, then `cargo publish --dry-run --locked --features http-publish`.

   It uses no `.cargo/config.toml` patch, so the crate builds against the published client.
3. The `publish` job waits at the `release` environment. Review the run, then select **Approve and deploy**.
4. The job publishes the crate, then makes the tag `vx.y.z` on the release commit and the GitHub release.

A crates.io version cannot be replaced. Do not run the workflow again after crates.io accepts a version. To correct a bad release, publish a new version, and yank the bad one if necessary.
