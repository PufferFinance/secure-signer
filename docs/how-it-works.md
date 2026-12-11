---
layout: default
title: How it works
nav_order: 2
---

# How it works

Each program runs as an Automata `atakit` workload in an Intel TDX confidential virtual machine. The keys are made inside the machine and never leave it. When a program makes a new key, the Automata portal in the same machine signs the public key with the machine's session key. The session was registered on chain when the machine started, so anyone can check the signature and the workload against a contract.

## The parts

| Part | What it is |
| --- | --- |
| TDX machine | A confidential virtual machine on Intel TDX hardware. The workload files target Google Cloud `c3-standard-4` machines with an Automata Linux base image, see [Base image]({{ site.baseurl }}/run-on-tdx/#base-image). |
| Workload | One program packed as a container with its settings. The files are in `container/<program>/atakit-workload.toml`. Building a workload gives an archive (`.atawl`) and a measurement of it. |
| Workload id | The id of a published workload. It is made from the publisher key, the workload name and the version. It takes the place of the SGX `MRENCLAVE` value. |
| Automata portal | A service inside the TDX machine. The programs talk to it through the socket `/run/atakit-portal.sock`. It holds the session key and signs data for the program. |
| Session | Made when the machine starts. The portal registers it in the SessionRegistry contract with the workload id, the hardware evidence and the session owner. A session has an end time. |
| SessionRegistry | A contract on chain. `verifySessionSignature` checks that a session key signed a digest. `getSession` returns the session, with its workload id. |
| Encrypted data disk | The disk at `/data` inside the machine. It holds the keys and the slashing protection files. It is encrypted, and the TPM opens it only for the same platform, base image and workload. |

## From a new key to a check on chain

1. A caller asks a program for a new key, for example `POST /eth/v1/keygen/bls` on the secure-signer.
2. The program makes the key inside the machine and saves the secret key on the encrypted data disk, under `/data/keys/`.
3. The program asks the portal to sign a message. For the secure-signer the message is the public key. The portal signs `keccak256("ATAKIT_SESSION_SIGN_V1" || message)` with the session key.
4. The program returns the public key and the evidence: the session id, the signature, the session public key and the owner public key.
5. The caller calls the SessionRegistry: is the signature right, and does the session belong to the workload id the caller trusts? See [Check an attestation]({{ site.baseurl }}/check-attestation/).

## How slashing protection works

The secure-signer and the validator keep one slashing protection file for each BLS key, in `/data/slashing/`. The file is made together with the key. On every sign request the program reads the file of the key first, and if the file is missing it signs nothing.

- **Blocks.** A block is refused if its slot is not higher than the slot of the last signed block.
- **Attestations.** An attestation is refused if its source epoch is lower than the last source epoch, or its target epoch is not higher than the last target epoch.

A refused request gets HTTP 412, "Signing operation failed due to slashing protection rules". If the request is allowed, the program writes the new slot or epochs to the file before it signs. Other message types are not checked against the file.

This protects one signer per key. If the same key signs somewhere else too, the file does not know about it.

## What you trust

- Intel TDX hardware, and the Automata Linux base image and portal.
- The SessionRegistry and the other Automata registry contracts on the chain you check against.
- The workload id you compare with. You can build the workload from this repository yourself and compare its measurement with the published one.

## What the emulator changes

The emulator runs the same programs and the same workload files on your computer. It uses local test chains, makes up the hardware evidence, and keeps the data disk as a plain folder. So it shows that the programs and their checks work, but it is not a proof that real hardware ran them. See [Run it locally]({{ site.baseurl }}/run-locally/).
