---
layout: default
title: Moving from the SGX version
nav_order: 7
---

# Moving from the SGX version

This page is for people who ran or called the SGX version of Secure-Signer. It lists what changed for a caller and for an operator. The old version is described in [The older SGX version]({{ site.baseurl }}/sgx-version/).

## What changed, in short

| | SGX version | TDX version |
| --- | --- | --- |
| Hardware | Intel SGX enclave, inside the Occlum library OS | Intel TDX confidential virtual machine |
| Cloud | Azure DC-Series machines | Google Cloud `c3-standard-4` machines |
| Proof for a new key | Intel attestation report (EPID, through Intel's attestation service) | Signature of a session that is registered on chain (Automata portal and SessionRegistry) |
| What identifies the code | `MRENCLAVE` (and `MRSIGNER`) | Workload id |
| How a caller checks it | Check the Intel certificate chain and the report locally | Call `SessionRegistry.verifySessionSignature` and `getSession` (see [Check an attestation]({{ site.baseurl }}/check-attestation/)) |
| How it starts | `occlum run /bin/secure-signer <port>` in a container with the SGX devices | `atakit` workload on a TDX machine, or the program started directly |
| Container | Ubuntu 20.04 with SGX and Occlum packages | Debian bookworm-slim with `ca-certificates` and `libssl3` |
| Key folder | `./etc/keys/` in the Occlum file system | `./data/keys/` on the encrypted data disk |
| Slashing protection folder | `./etc/slashing/` | `./data/slashing/` (same file format) |
| Port | First command line argument | Port setting (`SECURE_SIGNER_PORT`, `VALIDATOR_PORT`, `GUARDIAN_PORT`), then the first argument |
| Default port of the secure-signer | 3031 | 9001 |

## Changes in the API

The routes are the same. These request and answer formats changed:

### 1. Evidence in every key generation answer

`POST /eth/v1/keygen/bls` and `POST /eth/v1/keygen/secp256k1` (secure-signer), and `POST /eth/v1/keygen` (guardian), return `pk_hex` and `evidence`. The fields of `evidence` changed:

| SGX version | TDX version |
| --- | --- |
| `raw_report`, `signed_report`, `signing_cert` | `session_id`, `signature`, `session_public_key`, `owner_public_key` |

`session_public_key` and `owner_public_key` are objects: `{"typeId": 3, "key": "0x04..."}`.

### 2. The validator key payload

The answer of `POST /bls/v1/keygen` (validator) lost `intel_sig`, `intel_report` and `intel_x509`, and has `session_id`, `attestation_signature` and `session_public_key` instead. Here `session_public_key` is only the key, as a hex string. With `doRemoteAttestation: false`, `session_id` and `attestation_signature` are empty and `session_public_key` is `"0x"`.

### 3. The guardian key request

`POST /eth/v1/keygen` (guardian) took `{"blockhash": ...}`. It now takes:

```json
{ "block_number": 1, "guardian_module_address": "0x...", "chain_id": 560048 }
```

The portal signs these three values together with the new public key.

### 4. The custody request

`POST /guardian/v1/validate-custody` changed its fields:

| SGX version | TDX version |
| --- | --- |
| `mrenclave`, `mrsigner` | `workloadId` (the validator's workload id) |
| `verifyRemoteAttestation` | `verifySession` |
| (none) | `chainId`, `guardianModuleAddress` (both needed) |

The guardian's signature in the answer now also covers `guardianModuleAddress` and `chainId`. The answer fields are the same.

### Not changed

`GET /upcheck`, `GET /eth/v1/keystores`, `GET /eth/v1/keygen/secp256k1`, `GET /eth/v1/keygen`, `GET /api/v1/eth2/publicKeys`, `POST /api/v1/eth2/sign/{bls_pk_hex}`, `POST /api/v1/eth2/deposit` and `POST /guardian/v1/sign-exit` have the same request and answer formats.

## For operators

- **Keys.** Neither version has a route to export or import a secret key, so a key made inside an SGX enclave stays there. How to move an existing validator key from an SGX machine to a TDX machine was not tested and is not described here.
- **Slashing protection files.** If you move key files to a new machine yourself, move the slashing protection files of the same keys too, into `data/slashing/`. Without the file of a key, every sign request for that key fails with HTTP 500, and the program signs nothing.
- **Never sign with the same key on two machines.** Each machine has its own slashing protection file, so two machines with the same key do not protect you from each other.
- **The command line client** of the SGX version (`--mrenclave` and the other flags on the old pages) was not moved to TDX and does not build. Use the HTTP API.
