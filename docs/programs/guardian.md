---
layout: default
title: guardian
parent: The programs
nav_order: 3
---

# guardian

The guardian program holds a guardian's keys for the Puffer protocol. It makes the guardian's ETH key, takes custody of a validator's key share after it has checked the validator's answer, and signs voluntary exit messages with that key share.

**Who runs it:** a Puffer guardian.

**Where it was tested:** on the local emulator on 8 Dec 2026 ([Run it locally]({{ site.baseurl }}/run-locally/), steps 8 to 10), and on a GCP TDX machine for the Puffer protocol on the Hoodi test network (see [Home]({{ site.baseurl }}/)).

## What it does

| Route | What it does |
| --- | --- |
| `POST /eth/v1/keygen` | Makes a guardian ETH key. The portal signs the payload `abi.encode("ROTATE_GUARDIAN_KEY", guardian_module_address, chain_id, block_number, public_key)`, so the guardian contract can check the key. HTTP 201. |
| `GET /eth/v1/keygen` | Lists the guardian ETH keys, in compressed form. |
| `POST /guardian/v1/validate-custody` | Checks a validator's key payload, keeps the guardian's key share, and returns the guardian's signature for the protocol. |
| `POST /guardian/v1/sign-exit` | Signs a voluntary exit with the guardian's key share. The exit is for epoch 0. |
| `GET /upcheck` | Health check. |

## The custody check

`POST /guardian/v1/validate-custody` does these checks, in this order. If one fails, it answers HTTP 500 with the reason as text and keeps nothing.

1. With `verifySession: true`: the session fields are not empty, and the SessionRegistry confirms the portal signature over the validator's payload. If `workloadId` is not empty, the session must belong to that workload.
2. The deposit signature and the deposit data root in the payload are right.
3. The guardian can decrypt its key share with the guardian key named in `guardianEnclavePublicKey`, and the share fits the public key set.

Then it saves the key share and signs, with its ETH key, the keccak256 hash of `abi.encode(guardianModuleAddress, chainId, validatorIndex, public key, withdrawal credentials, deposit signature, deposit data root)`.

Always send the validator's expected workload id in `workloadId`. With an empty `workloadId`, the guardian checks the signature but not which workload made it.
{: .important }

The session check needs two settings: `SESSION_REGISTRY_ADDRESS`, and `SESSION_REGISTRY_RPC_URL` (or `EMULATOR_RPC_URL`, which the emulator sets and which wins). The guardian workload file sets the Hoodi values.
