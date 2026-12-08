---
layout: default
title: validator
parent: The programs
nav_order: 2
---

# validator

The validator program makes a new BLS validator key inside the TDX machine and splits it into key shares, one for each guardian, each encrypted with that guardian's key. It also signs the 32 ETH deposit for the key, and later signs for a consensus client like the secure-signer does.

**Who runs it:** a node operator in the Puffer protocol who wants the validator key made inside a TDX machine. In the Puffer tools this is optional: without a validator machine, the key is made on the operator's computer.

**Where it was tested:** on the local emulator on 8 Dec 2026 ([Run it locally]({{ site.baseurl }}/run-locally/), steps 8 and 9). It has not run on a real TDX machine yet.

## What it does

| Route | What it does |
| --- | --- |
| `POST /bls/v1/keygen` | Makes a BLS key with threshold key shares for the given guardian keys, saves the key and its slashing protection file, signs the deposit, and returns the key payload. With `doRemoteAttestation: true` the payload carries the portal signature. HTTP 201. |
| `GET /eth/v1/keystores` | Lists the BLS public keys it holds, as `{"data": [{"pubkey": ...}]}`. |
| `GET /api/v1/eth2/publicKeys` | Lists the same keys as a plain list, for a consensus client. |
| `POST /api/v1/eth2/sign/{bls_pk_hex}` | Signs a Web3Signer sign request, with the same slashing protection as the secure-signer. |
| `GET /upcheck` | Health check. |

## What the portal signs

For `POST /bls/v1/keygen`, the portal does not sign the public key alone. It signs a 64-byte payload:

- 32 bytes: the keccak256 hash of the public key set, the public key, the deposit signature, the deposit data root, each encrypted key share with its public key share and its guardian key, and the threshold;
- then 32 zero bytes.

The guardian builds the same payload again from the answer when it checks it.

## The answer goes to the guardians

The answer of `POST /bls/v1/keygen` is what each guardian gets in `POST /guardian/v1/validate-custody` (field `keygenPayload`). See [guardian]({{ site.baseurl }}/programs/guardian/).
