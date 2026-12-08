---
layout: default
title: secure-signer
parent: The programs
nav_order: 1
---

# secure-signer

The secure-signer is a remote signer for one or more Ethereum validators. It makes the BLS keys inside the TDX machine, signs for a consensus client with the Web3Signer sign API, and keeps a slashing protection file for each key. This is the program that the Ethereum Foundation grant was for.

**Who runs it:** a node operator, next to their consensus client.

**Where it was tested:** on the local emulator on 8 Dec 2026 ([Run it locally]({{ site.baseurl }}/run-locally/), step 7). It has not run on a real TDX machine yet.

## What it does

| Route | What it does |
| --- | --- |
| `POST /eth/v1/keygen/bls` | Makes a BLS key and its slashing protection file. Returns the public key and the [attestation evidence]({{ site.baseurl }}/check-attestation/) over the 48-byte public key. HTTP 201. |
| `GET /eth/v1/keystores` | Lists the BLS public keys it holds. |
| `POST /eth/v1/keygen/secp256k1` | Makes an ETH (secp256k1) key. Returns the uncompressed public key (65 bytes) and the evidence over the compressed key (33 bytes). HTTP 201. |
| `GET /eth/v1/keygen/secp256k1` | Lists the ETH public keys it holds, in compressed form (33 bytes). |
| `POST /api/v1/eth2/sign/{bls_pk_hex}` | Signs a Web3Signer sign request with the BLS key. Blocks and attestations are checked against the slashing protection file first. |
| `POST /api/v1/eth2/deposit` | Signs a deposit message for one of its keys and returns the deposit data. |
| `GET /upcheck` | Health check. |

## Use it with a consensus client

Point the consensus client's Web3Signer setting at `http://<host>:<port>` and give it the public keys from `GET /eth/v1/keystores`. The sign route takes the same JSON body as Web3Signer: a field `type` (for example `ATTESTATION`, `BLOCK_V2`, `RANDAO_REVEAL`) and the fields of that type.

Only the attestation and `BLOCK_V2` sign requests were tested (on the emulator). The connection with a real consensus client was not tested for this version.
{: .warning }

The secure-signer does not check who calls it. Let only your consensus client and your own systems reach its port.

## Keys you already have

The old pages of the SGX version described a keystore import. The server has no import route, in this version and in the last SGX code: it signs only with keys that it made itself. If you move from the SGX version, see [Moving from the SGX version]({{ site.baseurl }}/moving-from-sgx/).
