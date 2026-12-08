---
layout: default
title: Check an attestation
nav_order: 6
---

# Check the attestation of a new key

Every key generation answer carries an `evidence` object. With it, anyone can check on chain that the key was made inside a workload that runs in a TDX machine, and which workload it was. This page shows the check for a BLS key of the secure-signer, with `cast` from Foundry.

The commands below were run on 8 Dec 2026 against the local emulator chain of [Run it locally]({{ site.baseurl }}/run-locally/) (step 7). On a real TDX machine you run the same calls against the public chain where the session is registered (Hoodi in our tests).
{: .note }

## What the evidence means

```json
{
  "pk_hex": "0xa27a...",
  "evidence": {
    "session_id": "0x2fc0...",
    "signature": "0x3a3f...",
    "session_public_key": { "typeId": 3, "key": "0x04e5..." },
    "owner_public_key": { "typeId": 3, "key": "0x04cc..." }
  }
}
```

- `session_id`: the session of the workload. When the TDX machine starts, the Automata portal registers the session in the SessionRegistry contract, together with the workload id and the hardware evidence.
- `signature`: the portal's signature, made with the session key, over the new public key.
- `session_public_key`: the session key. `typeId` 3 means a secp256k1 key.
- `owner_public_key`: the key of the session owner, the operator who started the machine.

The portal does not sign the public key bytes directly. It signs this digest:

```text
digest = keccak256("ATAKIT_SESSION_SIGN_V1" || message)
```

For the secure-signer, `message` is the public key: the 48 bytes of the BLS key, or the 33 bytes of the compressed ETH key. For the guardian and the validator, `message` is a longer payload; see [the programs]({{ site.baseurl }}/programs/).

## 1. Compute the digest

Use the answer of `POST /eth/v1/keygen/bls`. Step 7 of [Run it locally]({{ site.baseurl }}/run-locally/) saved it as `$tmp/bls-key.json`. Run the commands below in that folder, in the same terminal (`cd "$tmp"`), or put the full path in place of `bls-key.json`.

```bash
pk=$(jq -r .pk_hex bls-key.json)
digest=$(cast keccak "$(cast concat-hex "$(cast from-utf8 ATAKIT_SESSION_SIGN_V1)" "$pk")")
echo "$digest"
```

## 2. Ask the SessionRegistry

```bash
registry=0xb541f183E73396E04Aa69902099B565EfD4FE207
rpc=http://127.0.0.1:8546   # the emulator chain; use a Hoodi RPC for a real machine
session=$(jq -r .evidence.session_id bls-key.json)
cast call "$registry" 'verifySessionSignature(bytes32,(uint8,bytes),bytes32,bytes)(bool)' \
  "$session" \
  "($(jq -r .evidence.session_public_key.typeId bls-key.json),$(jq -r .evidence.session_public_key.key bls-key.json))" \
  "$digest" "$(jq -r .evidence.signature bls-key.json)" \
  --rpc-url "$rpc"
```

You should see `true`. If you change one byte of the key, you see `false`.

## 3. Check which workload made the key

A valid signature only says that some registered session signed. You must also check that the session belongs to the workload you trust:

```bash
cast call "$registry" 'isSessionActive(bytes32)(bool)' "$session" --rpc-url "$rpc"
cast call "$registry" \
  'getSession(bytes32)((bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint64,uint64))' \
  "$session" --rpc-url "$rpc"
```

The first call should give `true`. In the second answer, the fifth value is the workload id. Compare it with the id of the workload you expect, for example the id that `atakit workload publish` printed for the published version, or `just emulator-status` on the emulator.

The guardian does both checks (the signature and the workload id) for the validator's key payload when it takes custody of a key share. See [The programs]({{ site.baseurl }}/programs/).

## What this check does not prove

- It does not prove that the workload's code is the code you read. For that, build the workload yourself and compare its measurement with the published one (see [Run it on a TDX machine]({{ site.baseurl }}/run-on-tdx/)).
- On the emulator, the hardware evidence is made up. Only a session registered on a public chain by a real TDX machine says that real hardware ran the workload.
