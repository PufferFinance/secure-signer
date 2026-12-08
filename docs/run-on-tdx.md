---
layout: default
title: Run it on a TDX machine
nav_order: 5
---

# Run it on a TDX machine

This page is not a full guide yet. Step-by-step instructions for an outside operator to run a program on their own TDX machine were not written and tested for this version. This page shows what was run, and what you need.
{: .warning }

## What was run

- **Building a workload archive.** Tested on 8 Dec 2026 for the secure-signer, on macOS with Docker (steps below).
- **The guardian on a real TDX machine.** Puffer built, published and deployed the guardian workload `v0.2.4` on a Google Cloud `c3-standard-4` TDX machine on 12 Nov 2026, for the Puffer protocol on the Hoodi test network. That run used Puffer's own publisher key, session owner key and guardian contract allow list.
- **The validator and the secure-signer on a real TDX machine.** Not run yet.

## What you need

- A cloud project with Intel TDX machines. The workload files target Google Cloud `c3-standard-4` with the base image `automata-linux:v0.3.1-debug`.
- `atakit` 0.6.0 and Docker (see [Run it locally]({{ site.baseurl }}/run-locally/), step 1).
- A publisher key with gas on the target chain, to publish the workload in the WorkloadRegistry. The workload id is made from this key, the workload name and the version.
- A session owner key with gas, to register the session of the machine in the SessionRegistry.
- Any contract that checks your keys must allow your workload id. For the guardian this is the guardian contract of the Puffer protocol.

## Build the workload archive

From the repository root, with Docker running:

```bash
mkdir -p build/workloads
atakit workload build -d . --file container/secure-signer/atakit-workload.toml -o build/workloads
atakit workload info build/workloads/secure-signer-v0.2.1.atawl
```

The build writes `build/workloads/secure-signer-v0.2.1.atawl`. In the info you should see: the base image `automata-linux:v0.3.1-debug`, the port `9003:9001/tcp`, the encrypted disk `secure-signer-data:10GB`, and a `Measurement` part with the manifest SHA-256 and the `PCR23` value. Use the file of the `validator` or the `guardian` in the same way.

**Check the architecture before you publish.** The TDX machines are x86 (`linux/amd64`). On a Mac with an Apple chip, this build made an `arm64` image (we read this from the image settings inside the archive), which does not run there. Check the image that the build made:

{% raw %}
```bash
docker image inspect secure-signer:v0.2.1 --format '{{.Architecture}}'
```
{% endraw %}

For a real machine you must see `amd64`. This `docker image inspect` check was not run for this page. A build on an x86-64 Linux computer should give `amd64`; this was not tested either. On other computers, see the Buildx `--platform` notes in `container/README.md`; that way was not tested for this page.

The build copies the Rust code into the image, so any change in `src/`, `Cargo.toml` or `Cargo.lock` gives a new measurement. A new measurement needs a new, unused workload version before you publish it.

## Publish and deploy

The next commands are `atakit workload publish` (it writes the workload to the WorkloadRegistry, a transaction) and `atakit cloud deploy` (it starts the TDX machine and the session). Their options are in `atakit workload publish --help` and `atakit cloud deploy --help`, and the workload notes are in `container/README.md` in the repository.

These two steps were run for the guardian only, with Puffer's setup. They are not written here as steps for you, because nobody has followed them from start to end with another setup. Two rules from the workload notes matter for keys:

- The data disk is encrypted and opens only for the same platform, base image and workload. A new workload version cannot read the old disk without a recovery plan.
- Do not use the disk option `overwrite` on a disk that holds validator keys or slashing protection files.

After the deploy, check the attestation of a new key as in [Check an attestation]({{ site.baseurl }}/check-attestation/), with the RPC of the public chain.
