---
layout: default
title: The programs
nav_order: 3
has_children: true
---

# The programs

The repository builds three server programs from one Rust package (`puffersecuresigner`). Each one is a separate workload with its own data disk and its own session.

| Program | Workload file | Port inside the workload | Port on the machine (set in the workload file) | Port setting | Default port when started by hand |
| --- | --- | --- | --- | --- | --- |
| [secure-signer]({{ site.baseurl }}/programs/secure-signer/) | `container/secure-signer/atakit-workload.toml` | 9001 | 9003 | `SECURE_SIGNER_PORT` | 9001 |
| [validator]({{ site.baseurl }}/programs/validator/) | `container/validator/atakit-workload.toml` | 9001 | 9002 | `VALIDATOR_PORT` | 3031 |
| [guardian]({{ site.baseurl }}/programs/guardian/) | `container/guardian/atakit-workload.toml` | 9001 | 9001 | `GUARDIAN_PORT` | 3031 |

Common rules for all three:

- **Port.** The program reads its port setting first, then the first command line argument, then uses the default above.
- **Fork version.** `GENESIS_FORK_VERSION` (or the second argument) sets the genesis fork version, as hex. The default is `00000000`. The workload files set `0x10000910`, the Hoodi value.
- **Data.** Keys are in `./data/keys/bls_keys/` and `./data/keys/eth_keys/`, and slashing protection files in `./data/slashing/`, relative to the folder where the program starts. In a workload this is the encrypted disk at `/data`.
- **Errors.** Error answers are plain text, not JSON.
- **Health.** `GET /upcheck` answers HTTP 200 with an empty body.

All routes, with their request and answer formats, are in the [API reference]({{ site.baseurl }}/api.html).

## The command line client

The repository also has the code of a command line client (`src/cli`), from the SGX version. It is not part of the TDX version: it checks an SGX `MRENCLAVE` value, which does not exist on TDX. Use the HTTP API instead. See [The older SGX version]({{ site.baseurl }}/sgx-version/).
