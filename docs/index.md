---
layout: default
title: Home
nav_order: 1
description: "Secure-Signer keeps Ethereum validator keys inside an Intel TDX confidential machine and refuses to sign slashable blocks and attestations."
permalink: /
---

# Secure-Signer

Secure-Signer keeps Ethereum validator keys inside an Intel TDX confidential machine. It signs for your consensus client through the Web3Signer API, and it refuses to sign a block or an attestation that could get the validator slashed.
{: .fs-6 .fw-300 }

[Run it locally]({{ site.baseurl }}/run-locally/){: .btn .btn-primary .fs-5 .mb-4 .mb-md-0 .mr-2 }
[View it on GitHub](https://github.com/PufferFinance/secure-signer){: .btn .btn-blue .fs-5 .mb-4 .mb-md-0 .mr-2 }
[API reference]({{ site.baseurl }}/api.html){: .btn .btn-green .fs-5 .mb-4 .mb-md-0 }

---

## What it is today

The first version of Secure-Signer ran in Intel SGX enclaves. This version runs in Intel TDX confidential virtual machines, with the Automata `atakit` tools. A TDX machine keeps its memory encrypted and closed to the cloud provider and the host. Instead of an Intel SGX report, each new key now comes with a signature from a session that is registered on chain, so anyone can check where the key was made. See [How it works]({{ site.baseurl }}/how-it-works/).

The repository has three programs:

| Program | What it does | Who runs it |
| --- | --- | --- |
| [secure-signer]({{ site.baseurl }}/programs/secure-signer/) | Makes BLS validator keys inside the machine, signs for a consensus client, signs deposits, and keeps a slashing protection record for each key. | A node operator, as the remote signer of a validator. |
| [validator]({{ site.baseurl }}/programs/validator/) | Makes a BLS validator key, splits it into key shares encrypted for a set of guardians, and signs for a consensus client. | A node operator in the Puffer protocol. |
| [guardian]({{ site.baseurl }}/programs/guardian/) | Makes a guardian key, checks a validator's new key and keeps its key share, and signs voluntary exits. | A Puffer guardian. |

## Status

This TDX version is new. The guardian runs on a TDX machine for the Puffer protocol on the Hoodi test network. All three programs also run on your own computer with the local emulator, see [Run it locally]({{ site.baseurl }}/run-locally/).

The workload files use a debug base image for now, so use this version on test networks only. See [Base image]({{ site.baseurl }}/run-on-tdx/#base-image).
{: .note }

The command line client of the SGX version is not part of the TDX version. See [The older SGX version]({{ site.baseurl }}/sgx-version/).

## Where to start

- To try it on your computer: [Run it locally]({{ site.baseurl }}/run-locally/).
- To run it on your own TDX machine: [Run it on a TDX machine]({{ site.baseurl }}/run-on-tdx/).
- If you ran the SGX version: [Moving from the SGX version]({{ site.baseurl }}/moving-from-sgx/).
- To call it from your code: [API reference]({{ site.baseurl }}/api.html) and [Check an attestation]({{ site.baseurl }}/check-attestation/).

## Thanks

Secure-Signer was funded by an [Ethereum Foundation grant](https://blog.ethereum.org/2023/02/22/allocation-update-q4-22).
