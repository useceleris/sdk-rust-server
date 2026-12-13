# Checks this crate. Run from the repository root:
#
#   make check   formatting, lints (the live suites included), the unit and
#                integration tests, the README snippets and the docs build,
#                each without and with the http-publish feature
#   make live    the acceptance suites against a real Celeris stack, from .env
#
# The Release workflow publishes the crate, after the client version that this
# crate needs is published; see docs/release.md.

.PHONY: check live

check:
	cargo fmt --check
	cargo clippy --all-targets --locked -- -D warnings
	cargo clippy --all-targets --features http-publish --locked -- -D warnings
	cargo clippy --test live --locked -- -D warnings
	cargo clippy --test live --features http-publish --locked -- -D warnings
	cargo test --locked
	cargo test --features http-publish --locked
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --features http-publish --locked

live:
	cargo test --locked --features http-publish --test live -- --test-threads=1
