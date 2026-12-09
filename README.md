# Secure-Signer

Secure-Signer keeps Ethereum validator keys inside an Intel TDX confidential virtual machine. It signs for a consensus client through the Web3Signer API, and it refuses to sign a block or an attestation that could get the validator slashed.

The first version ran in Intel SGX enclaves. This version runs in Intel TDX machines, with the Automata `atakit` tools. Each new key comes with a signature from a session that is registered on chain, so anyone can check which workload made the key.

**Documentation:** <https://pufferfinance.github.io/secure-signer>

## The three programs

| Program | What it does | Who runs it |
| --- | --- | --- |
| `secure-signer` | Makes BLS validator keys inside the machine, signs for a consensus client, signs deposits, and keeps a slashing protection file for each key. | A node operator, as the remote signer of a validator |
| `validator` | Makes a BLS validator key, splits it into key shares encrypted for a set of Puffer guardians, and signs for a consensus client. | A node operator in the Puffer protocol |
| `guardian` | Makes a Puffer guardian key, checks a validator's new key and keeps its key share, and signs voluntary exits. | A Puffer guardian |

This TDX version is new, and its workload files use a debug base image for now, so use it on test networks only. The guardian runs on a TDX machine for the Puffer protocol on the Hoodi test network.

## Start here

- Run all three programs on your computer: [Run it locally](https://pufferfinance.github.io/secure-signer/run-locally)
- Call them from your code: [API reference](https://pufferfinance.github.io/secure-signer/api) and [Check an attestation](https://pufferfinance.github.io/secure-signer/check-attestation)
- You ran the SGX version: [Moving from the SGX version](https://pufferfinance.github.io/secure-signer/moving-from-sgx) and [The older SGX version](https://pufferfinance.github.io/secure-signer/sgx-version)
- Build, test, and the layout of the repository: [Developers](https://pufferfinance.github.io/secure-signer/developers/)
- Run a program on a TDX machine: [Run it on a TDX machine](https://pufferfinance.github.io/secure-signer/run-on-tdx)

The pages are also in the [`docs`](docs) folder. The API description is [`resources/openapi.yaml`](resources/openapi.yaml).

## Build

You need Rust 1.91 (pinned in `rust-toolchain.toml`).

```bash
cargo build --locked --bins
```

## Use as a library

The crate `puffersecuresigner` is also a Rust library, with HTTP clients for the three programs, the request and answer types, and the Ethereum consensus types.

## The command line client

The command line client of the SGX version (`src/cli`) is not part of the TDX version. Use the HTTP API.

## Acknowledgements

Secure-Signer was funded by an [Ethereum Foundation grant](https://blog.ethereum.org/2023/02/22/allocation-update-q4-22).

## License

Released under the Apache 2.0 License. See [LICENSE](LICENSE).
