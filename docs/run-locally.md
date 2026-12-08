---
layout: default
title: Run it locally
nav_order: 4
---

# Run it locally with the emulator

This page starts all three programs on your own computer and calls each of them once. You need no TDX machine and no cloud account. It takes about 30 minutes, most of it for the first build.

The emulator is part of the Automata `atakit` tool. It copies the Hoodi test network into a local test chain, registers your programs there, and gives each program a portal socket (a local file that the program talks to) that signs like the real Automata portal. No transaction goes to Hoodi or to any other public network.

**What the emulator does not prove.** The emulator makes up the hardware evidence. A run on it shows that the programs and their checks work. It does not show that real TDX hardware runs the code, and it does not test the encrypted data disk. For that you need a real TDX machine (see [Run it on a TDX machine]({{ site.baseurl }}/run-on-tdx/)).

Steps 2 to 11 were run on 8 Dec 2026 on macOS on an Apple chip, with the TDX code before it was merged and on other local ports. Step 1 was run earlier with atakit 0.6.0.
{: .note }

## Before you start

You need these tools. The versions are the ones used for the test run.

| Tool | Version used | Note |
| --- | --- | --- |
| Rust | 1.91 | The repository pins this version, so `rustup` picks it for you. |
| Git, jq, just, curl, xxd | any recent | `just` runs the short commands in the repository's `justfile`. |
| Foundry (`anvil`, `cast`) | 1.10.1 | Update with `foundryup`. Older versions were not tested with these steps. |
| atakit | 0.6.0 | Install it in step 1. |

Use a short folder for the repository, for example `~/ss`. The emulator makes socket files inside the repository folder, and macOS refuses a socket path longer than about 100 characters. A long folder name fails in step 5 with "path must be shorter than SUN_LEN".

## 1. Install atakit

```bash
git clone --branch v0.3.1-preview --single-branch https://github.com/automata-network/atakit.git
cd atakit
rustup toolchain install 1.91
cargo +1.91 install --locked --path crates/atakit-cli --force
atakit --version
```

You should see: `atakit 0.6.0`. The test run used commit `663c4db` of that branch, built with Rust 1.91.

## 2. Get the code

```bash
git clone https://github.com/PufferFinance/secure-signer.git ~/ss
cd ~/ss
cargo build --locked --bins
```

The build makes the three programs `guardian`, `validator` and `secure-signer`. Run all later commands from this folder.

## 3. Make test keys

The emulator needs three keys: a publisher key (it signs the workload, and the workload id is made from it), a session owner key (it owns the sessions), and a gas key. Make new test keys in their own folder, so that they never mix with real keys:

```bash
export ATAKIT_CONFIG_DIR="$HOME/.config/atakit-secure-signer-test"
mkdir -p "$ATAKIT_CONFIG_DIR" && chmod 700 "$ATAKIT_CONFIG_DIR"
(
  set -euo pipefail
  umask 077
  for name in publisher session_owner gas; do
    wallet=$(cast wallet new --json)
    printf '%s' "$wallet" | jq -er '(if type == "array" then . else .data end)[0].private_key' > "$ATAKIT_CONFIG_DIR/$name.key"
    printf '%s' "$wallet" | jq -er '(if type == "array" then . else .data end)[0].address' > "$ATAKIT_CONFIG_DIR/$name.address"
  done
)
```

The `if type` part reads the output of both older and newer Foundry versions. Keep `ATAKIT_CONFIG_DIR` set in every terminal you open for this page. These are throw-away keys for the local test chain. Do not send funds to them.

## 4. Write the atakit settings

```bash
cat > "$ATAKIT_CONFIG_DIR/config.toml" <<EOF
[image.repositories]
automata = { repo = "automata-network/automata-linux" }

[chains.hoodi]
rpc_url = "https://ethereum-hoodi-rpc.publicnode.com"
chain_id = 560048
session_registry = "0xb541f183E73396E04Aa69902099B565EfD4FE207"
workload_registry = "0xC75F71f4b27dF63e5aBe4A273b22c0a7e57a810f"
base_image_registry = "0x6b837e4Cc2A7BDaA1d938CEE7fa0b82458dA0b14"

[keys.publisher]
type = "es256k"
mode = "provisioned"
file = "$ATAKIT_CONFIG_DIR/publisher.key"

[keys.session_owner]
type = "es256k"
mode = "provisioned"
file = "$ATAKIT_CONFIG_DIR/session_owner.key"

[keys.gas]
type = "es256k"
mode = "provisioned"
file = "$ATAKIT_CONFIG_DIR/gas.key"

[publish]
chain = "hoodi"
owner_key = "publisher"
relay_key = "gas"

[cloud.providers.gcp]
platform = "gcp"
project = "YOUR_GCP_PROJECT_ID"
region = "YOUR_GCP_REGION"

[cloud.defaults]
chain = "hoodi"
registration = "required"
owner_key = "session_owner"
gas_wallet = "gas"
image = "automata-linux:v0.3.1-debug"

[cloud.targets.gcp-c3-standard-4]
provider = "gcp"
vmtype = "c3-standard-4"
EOF
atakit keys ls
```

You should see the three keys `publisher`, `session_owner` and `gas`.

The `image` line is the debug base image that these steps were run with. It is not for production. When the [Base image]({{ site.baseurl }}/run-on-tdx/#base-image) part of "Run it on a TDX machine" names a new image, use that one here.

The SessionRegistry address is the same one that the guardian workload file (`container/guardian/atakit-workload.toml`) uses. The guardian checks sessions at that address, so the emulator must register them there too. The cloud part is not used to reach any cloud: the emulator only reads the machine type from it.

## 5. Start the local test chains

In terminal 1:

```bash
just dev-anvil
```

Leave it running. It copies Hoodi into a local chain on `http://127.0.0.1:8545`.

In terminal 2:

```bash
just emulator-up
just emulator-status | jq '{state, workloads: (.workloads | map_values({workload_id, session_id}))}'
```

You should see `"state": "ready"`, and a `workload_id` and a `session_id` for `guardian`, `validator` and `secure-signer`. The emulator registered them on a second local chain on `http://127.0.0.1:8546`. The workload ids are made from your publisher key, so they differ from the ids on this page or on any other computer.

## 6. Start the three programs

Each program runs in its own terminal. All three listen on port 9001 by default inside a workload, so give the validator and the secure-signer other ports here.

```bash
# terminal 3
just run guardian
```

```bash
# terminal 4
VALIDATOR_PORT=9002 just run validator
```

```bash
# terminal 5
SECURE_SIGNER_PORT=9003 just run secure-signer
```

`just run` starts the program with the settings of its workload file and with its own portal socket and data folder from the emulator. In terminal 2, check that all three answer:

```bash
for port in 9001 9002 9003; do
  curl -fsS -o /dev/null -w "port $port: HTTP %{http_code}\n" http://127.0.0.1:$port/upcheck
done
```

You should see `HTTP 200` three times.

## 7. Use the secure-signer

Run steps 7 to 10 one after the other in terminal 2. They reuse the shell variables `tmp`, `bls_pk` and `fork_info` that step 7 sets.

Make a BLS key. The answer holds the public key and the attestation evidence (the session id, the portal signature over the key, and the two public keys of the session).

```bash
tmp=$(mktemp -d)
curl -fsS -X POST -w '\nHTTP %{http_code}\n' -o "$tmp/bls-key.json" http://127.0.0.1:9003/eth/v1/keygen/bls
jq . "$tmp/bls-key.json"
bls_pk=$(jq -r .pk_hex "$tmp/bls-key.json")
curl -fsS http://127.0.0.1:9003/eth/v1/keystores | jq .
```

You should see `HTTP 201`, a `pk_hex` of 48 bytes, a filled `evidence` object, and the same key in the list.

Sign an attestation for this key. The body is a Web3Signer sign request.

```bash
fork_info='{"fork":{"previous_version":"0x10000910","current_version":"0x10000910","epoch":"0"},"genesis_validators_root":"0x0000000000000000000000000000000000000000000000000000000000000000"}'
root=0x0000000000000000000000000000000000000000000000000000000000000000
attestation() {
  jq -n --argjson fi "$fork_info" --arg r "$root" --arg s "$1" --arg t "$2" '{type: "ATTESTATION", fork_info: $fi,
    attestation: {slot: "1", index: "0", beacon_block_root: $r,
      source: {epoch: $s, root: $r}, target: {epoch: $t, root: $r}}}'
}
attestation 0 1 | curl -sS -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:9003/api/v1/eth2/sign/$bls_pk
```

You should see a `signature` and `HTTP 200`.

Now send the same attestation again. This would be a double vote, so the secure-signer must refuse it:

```bash
attestation 0 1 | curl -sS -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:9003/api/v1/eth2/sign/$bls_pk
```

You should see `Signing operation failed due to slashing protection rules` and `HTTP 412`.

Do the same with a block:

```bash
block() {
  jq -n --argjson fi "$fork_info" --arg r "$root" --arg slot "$1" '{type: "BLOCK_V2", fork_info: $fi,
    beacon_block: {version: "CAPELLA", block_header: {slot: $slot, proposer_index: "0",
      parent_root: $r, state_root: $r, body_root: $r}}}'
}
block 10 | curl -sS -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:9003/api/v1/eth2/sign/$bls_pk
block 10 | curl -sS -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:9003/api/v1/eth2/sign/$bls_pk
```

You should see `HTTP 200` for the first block and `HTTP 412` for the second one at the same slot.

Get the deposit data for the key:

```bash
jq -n --arg pk "$bls_pk" '{deposit: {pubkey: $pk,
  withdrawal_credentials: "0x0100000000000000000000001111111111111111111111111111111111111111",
  amount: "32000000000"}, genesis_fork_version: "0x10000910"}' \
| curl -sS -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:9003/api/v1/eth2/deposit
```

You should see `HTTP 200` and the fields `pubkey`, `withdrawal_credentials`, `amount`, `signature`, `deposit_message_root` and `deposit_data_root`. The withdrawal address here is test data. Do not use this answer for a real deposit.

## 8. Make a guardian key and a validator key

Make a guardian key. The three fields go into the payload that the portal signs, so a contract can check them later. The values here are test values.

```bash
curl -fsS -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' \
  -d '{"block_number":1,"guardian_module_address":"0x0000000000000000000000000000000000000001","chain_id":560048}' \
  -o "$tmp/guardian-key.json" http://127.0.0.1:9001/eth/v1/keygen
jq . "$tmp/guardian-key.json"
```

You should see `HTTP 201`, a `pk_hex` (an uncompressed key of 65 bytes) and filled evidence.

Ask the validator for a new BLS key, split for this one guardian:

```bash
jq -n --slurpfile g "$tmp/guardian-key.json" '{guardianPubkeys: [$g[0].pk_hex],
  withdrawalCredentials: "0100000000000000000000001111111111111111111111111111111111111111",
  threshold: 1, forkVersion: [16, 0, 9, 16], doRemoteAttestation: true}' \
| curl -fsS -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' --data-binary @- \
  -o "$tmp/validator-key.json" http://127.0.0.1:9002/bls/v1/keygen
jq '{bls_pub_key, deposit_data_root, shares: (.bls_enc_priv_key_shares | length), session_id}' "$tmp/validator-key.json"
```

You should see `HTTP 201`, one encrypted key share and a `session_id`. `forkVersion` `[16, 0, 9, 16]` is the Hoodi fork version `0x10000910`.

## 9. Give the key share to the guardian

The guardian checks the validator's answer before it keeps its key share. With `verifySession: true` it asks the SessionRegistry on the local chain if the portal signature is right, and if the session belongs to the expected validator workload.

```bash
validator_workload_id=$(just emulator-status | jq -er '.workloads.validator.workload_id')
guardian_pk_base64=$(jq -r '.pk_hex | ltrimstr("0x")' "$tmp/guardian-key.json" | xxd -r -p | base64 | tr -d '\n')
jq -n --slurpfile v "$tmp/validator-key.json" --arg w "$validator_workload_id" --arg g "$guardian_pk_base64" '{
  keygenPayload: $v[0], guardianEnclavePublicKey: $g, workloadId: $w, verifySession: true,
  validatorIndex: 0, chainId: 560048, guardianModuleAddress: "0x0000000000000000000000000000000000000001"}' \
  > "$tmp/custody-request.json"
curl -fsS -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' \
  --data-binary @"$tmp/custody-request.json" http://127.0.0.1:9001/guardian/v1/validate-custody
```

You should see `HTTP 200` with `enclaveSignature`, `blsPubKey` (the same key as the validator's `bls_pub_key`), `withdrawalCredentials`, `depositSignature` and `depositDataRoot`.

Note: `guardianEnclavePublicKey` is the guardian key in Base64, while `guardianPubkeys` in step 8 takes it in hex.

Two requests that the guardian must refuse, a wrong workload id and an empty session id:

```bash
jq '.workloadId = ("0x" + ("00" * 32))' "$tmp/custody-request.json" \
| curl -sS -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:9001/guardian/v1/validate-custody
jq '.keygenPayload.session_id = ""' "$tmp/custody-request.json" \
| curl -sS -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:9001/guardian/v1/validate-custody
```

You should see `HTTP 500` for both, with `Session workload mismatch` for the first and `Missing session_id in keygen payload` for the second.

## 10. Sign an exit with the guardian

The guardian signs a voluntary exit with its key share:

```bash
jq -n --slurpfile v "$tmp/validator-key.json" --argjson fi "$fork_info" '{
  blsPubKeySet: $v[0].bls_pub_key_set, guardianIndex: 0, validatorIndex: 0, forkInfo: $fi}' \
| curl -fsS -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:9001/guardian/v1/sign-exit
```

You should see `HTTP 200` with a `signature` and the signed `message` root.

## 11. Stop

Stop the three programs and `just dev-anvil` with Ctrl-C. Then:

```bash
just emulator-down
```

This removes the local chain and the sessions, and keeps the program data. To also delete the test keys that the programs made, add `--purge-data`.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| `path must be shorter than SUN_LEN` at step 5 | Move the repository to a shorter folder, run `just emulator-down`, and start step 5 again. |
| `missing field chainId` (HTTP 422) at step 9 | The custody request needs `chainId` and `guardianModuleAddress`. |
| `web3_clientVersion: RPC connection failed` at step 5 | Start `just dev-anvil` first and keep it running. |
