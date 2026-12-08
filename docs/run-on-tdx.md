---
layout: default
title: Run it on a TDX machine
nav_order: 5
---

# Run it on a TDX machine

This page is not a full guide yet. Step-by-step instructions for an outside operator to run a program on their own TDX machine were not written and tested for this version. This page shows the `atakit` commands, and says for each one whether it was run.
{: .warning }

## Base image

The commands on this page were run with the Automata Linux base image in the line below. The commands use it through the shell variable `IMAGE`, so this is the only place to change it:

```bash
export IMAGE=automata-linux:v0.3.1-debug
```

This is a **debug** image. Do not use it for production. A release image (`v0.3.5` or newer) will replace it, and this page will then name the new image.

The workload files (`container/<program>/atakit-workload.toml`) name the same image as their base image. A new image gives a new workload, so a change of the image also needs a new build and a new publish.

## What was run

- **Building a workload archive.** Run on 8 Dec 2026 for the secure-signer, on macOS with Docker (step 1 below).
- **The guardian on a real TDX machine.** Puffer built, published and deployed the guardian workload `v0.2.4` on a Google Cloud `c3-standard-4` TDX machine on 12 Nov 2026, for the Puffer protocol on the Hoodi test network, with the base image above. That run used the same three `atakit` commands as steps 1 to 3 below, with the guardian archive and Puffer's own publisher key, session owner key and guardian contract allow list.
- **The validator and the secure-signer on a real TDX machine.** Not run yet. Steps 2 and 3 below were not run for them.

## What you need

- A Google Cloud project with Intel TDX machines, and the Google Cloud CLI logged in to it (`gcloud auth login`, `gcloud config set project YOUR_GCP_PROJECT_ID`). The workload files target Google Cloud `c3-standard-4`.
- `atakit` 0.6.0 and Docker (see [Run it locally]({{ site.baseurl }}/run-locally/), step 1).
- The `atakit` settings from [Run it locally]({{ site.baseurl }}/run-locally/), step 4: the keys `publisher`, `session_owner` and `gas`, the chain `hoodi`, and the target `gcp-c3-standard-4`. Set your real project and region there.
- Gas on the target chain for the `gas` key. It pays for the publish and the session transactions.
- Any contract that checks your keys must allow your workload id. For the guardian this is the guardian contract of the Puffer protocol.

The examples below use the secure-signer. For another program, change three things: the workload file (`container/validator/...` or `container/guardian/...`), the archive name (`validator-v0.2.1.atawl` or `guardian-v0.2.4.atawl`) and the disk name (`validator-data` or `guardian-data`).

## 1. Build the workload archive

From the repository root, with Docker running:

```bash
mkdir -p build/workloads
atakit workload build -d . --file container/secure-signer/atakit-workload.toml -o build/workloads
atakit workload info build/workloads/secure-signer-v0.2.1.atawl
```

The build writes `build/workloads/secure-signer-v0.2.1.atawl`. In the info you should see: the [base image](#base-image) above, the port `9003:9001/tcp`, the encrypted disk `secure-signer-data:10GB`, and a `Measurement` part with the manifest SHA-256 and the `PCR23` value. The workload id is made from the publisher key, the workload name and the version. `workload build` takes the publisher key from `[publish] owner_key` in the settings (`--signing-key` changes it).

**Check the architecture before you publish.** The TDX machines are x86 (`linux/amd64`). On a Mac with an Apple chip, the secure-signer build on 8 Dec 2026 made an `arm64` image (we read this from the image settings inside the archive), which does not run there. For the guardian run on Hoodi, the build was run on a Mac with `DOCKER_DEFAULT_PLATFORM=linux/amd64` set, and that workload ran on the TDX machine:

```bash
DOCKER_DEFAULT_PLATFORM=linux/amd64 atakit workload build -d . --file container/secure-signer/atakit-workload.toml -o build/workloads
```

Check the image that the build made:

{% raw %}
```bash
docker image inspect secure-signer:v0.2.1 --format '{{.Architecture}}'
```
{% endraw %}

For a real machine you must see `amd64`. This `docker image inspect` check and the `linux/amd64` build of the secure-signer were not run for this page.

The build copies the Rust code into the image, so any change in `src/`, `Cargo.toml` or `Cargo.lock` gives a new measurement. A new measurement needs a new, unused workload version before you publish it.

## 2. Publish the workload

This writes the workload to the WorkloadRegistry contract on the chain. It is a transaction.

```bash
atakit workload publish build/workloads/secure-signer-v0.2.1.atawl \
  --chain hoodi --owner-key publisher --relay-key gas
```

`--owner-key` must be the same publisher key that the build used, and `--relay-key` is the key that pays the gas. The command asks before it sends (`--yes` skips the question). Save the workload id and the transaction hash that it prints.

Run for the guardian on Hoodi only (with the guardian archive, and with one key as both owner key and relay key). Not run for the secure-signer or the validator.

## 3. Deploy to a TDX machine

This makes the TDX machine on Google Cloud, sends it the workload, and registers the session on the chain (one more transaction).

```bash
atakit cloud deploy build/workloads/secure-signer-v0.2.1.atawl \
  --target gcp-c3-standard-4 --chain hoodi \
  --owner-key session_owner --gas-wallet gas \
  --image "$IMAGE" --name secure-signer-1 \
  --disk-setup secure-signer-data=create
atakit cloud status secure-signer-1 --target gcp-c3-standard-4 --live
```

- `--owner-key` is the session owner key. Its public key is the `owner_public_key` in every attestation of this machine (see [Check an attestation]({{ site.baseurl }}/check-attestation/)).
- `--disk-setup secure-signer-data=create` allows `atakit` to set up the empty data disk once. It is needed also for a new disk.
- `cloud status --live` shows the state of the machine and the portal. It does not check the attestation.

Run for the guardian on Hoodi only (with the guardian archive, the disk `guardian-data`, and Puffer's own key and target names). Not run for the secure-signer or the validator. In the guardian run, the deploy had to reach the portal on the machine on TCP ports 1024 and 2024 (the defaults of `--init-port` and `--status-port`), and a firewall rule allowed these ports only from the operator's IP address.

Two rules for the data disk:

- The data disk is encrypted and opens only for the same platform, base image and workload. A new workload version or a new base image cannot read the old disk without a recovery plan.
- Do not use `--disk-setup <disk>=overwrite` or `--overwrite-all-disks` on a disk that holds validator keys or slashing protection files. They erase the disk.

All options are in `atakit workload publish --help` and `atakit cloud deploy --help`.

After the deploy, check the attestation of a new key as in [Check an attestation]({{ site.baseurl }}/check-attestation/), with the RPC of the public chain.
