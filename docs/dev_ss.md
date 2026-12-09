---
layout: default
title: Developers
permalink: /developers/
nav_order: 8
---

# Developers

## Build

You need Rust 1.91. The repository pins it in `rust-toolchain.toml`, so `rustup` picks it in this folder.

```bash
cargo build --locked --bins
```

This builds the three programs `guardian`, `validator` and `secure-signer`. Build them with `--locked`: the lock file is part of what the workload measures.

To run them with the emulator, see [Run it locally]({{ site.baseurl }}/run-locally/). To start one by hand without a portal, set its port and start it, for example `SECURE_SIGNER_PORT=9003 cargo run --locked --bin secure-signer`. A key generation call then fails, because no portal answers. Only for tests, `CVM_AGENT_STUB=true` makes the programs return empty evidence instead of asking the portal.

## Tests

These tests need no server and no TDX machine:

```bash
cargo test --locked -p atakit-portal-client
cargo test --locked --test portal_client --test session_registry_abi
```

They check the portal client (the message format and the checks of the portal's answers) and the SessionRegistry ABI. They do not check hardware attestation.

If many tests fail with `path must be shorter than SUN_LEN`, your temporary folder has a long path, and the test socket path is too long for macOS. Run the tests with `TMPDIR=/tmp`.

The library tests run with:

```bash
cargo test --locked --lib -- --test-threads 1
```

Run them one at a time (`--test-threads 1`): some tests share the key folders. The tests in `client::tests` send requests, among them key generation calls, to fixed addresses: `localhost:9001`, `localhost:9002` and `localhost:9003`. Run them only when the programs on these ports are test programs that you started for this, and never while other programs listen there.

## Layout of the repository

| Path | What it holds |
| --- | --- |
| `src/bin/` | The entry points of the three programs, with their routes. |
| `src/enclave/secure_signer/`, `src/enclave/validator/`, `src/enclave/guardian/` | The handlers of each program. |
| `src/enclave/shared/` | Code that more than one program uses, among it the sign route and its slashing protection check. |
| `src/eth2/` | Ethereum consensus types, signing roots, and the slashing protection file (`slash_protection.rs`). |
| `src/io/` | Key files, the attestation evidence (`remote_attestation.rs`) and the SessionRegistry calls (`session_registry.rs`). |
| `src/client/` | An HTTP client library for the three programs, used by other Puffer tools and by the tests. |
| `src/cli/` | The command line client of the SGX version. Not part of the TDX version, and not built. |
| `crates/atakit-portal-client/` | The client for the Automata portal socket. |
| `container/` | The `Dockerfile` and the three workload files (`atakit-workload.toml`), and `container/README.md` with the workload notes. |
| `atakit-emulator.toml`, `justfile` | The emulator settings and the short commands used in [Run it locally]({{ site.baseurl }}/run-locally/). |
| `resources/` | The source of the [API reference]({{ site.baseurl }}/api.html) (OpenAPI). |
| `docs/` | This site. |

## The API reference

The API reference page is built from `resources/openapi.yaml` with Redocly:

```bash
npx @redocly/cli@2.12.3 build-docs resources/openapi.yaml -o docs/api.html
```

Change `resources/openapi.yaml` and build the page again in the same change.
