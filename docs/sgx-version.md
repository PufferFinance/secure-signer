---
layout: default
title: The older SGX version
nav_order: 10
---

# The older SGX version

The first version of Secure-Signer ran in Intel SGX enclaves, inside the Occlum library OS, on Azure DC-Series machines. This site now describes the Intel TDX version. If you still run the SGX version, or want to read about it, this page shows where it is.

## Where the SGX code is

| What | Where |
| --- | --- |
| The last SGX code | Commit [`e016932`](https://github.com/PufferFinance/secure-signer/tree/e016932eab9ea204c9fb20baec119a06dacbc600) (23 Apr 2024) |
| The last release of the SGX code | [`v0.1.0`](https://github.com/PufferFinance/secure-signer/releases/tag/v0.1.0) (code of 22 Mar 2024). The last SGX commit above has one change more. |
| The old pages of this site | The [`docs` folder of the last SGX commit](https://github.com/PufferFinance/secure-signer/tree/e016932eab9ea204c9fb20baec119a06dacbc600/docs) |
| The old API description | The [`resources` folder of the last SGX commit](https://github.com/PufferFinance/secure-signer/tree/e016932eab9ea204c9fb20baec119a06dacbc600/resources) |

The old container images on Docker Hub (`pufferfinance/secure_signer`, `pufferfi/validator` and `pufferfi/guardian`) were all made before the TDX version. There is no public container image of the TDX version.

## The command line client

The old pages describe a command line client that checks an SGX `MRENCLAVE` value, imports keystores, and writes deposit data. This client was not moved to TDX:

- Its code is still in the repository (`src/cli`), but it does not build, in the TDX version and also in the last SGX code.
- It checks an SGX `MRENCLAVE` value, which does not exist on TDX. A TDX key comes with session evidence instead (see [Check an attestation]({{ site.baseurl }}/check-attestation/)).
- Its keystore import sends `POST /eth/v1/keystores`. The server has only `GET` on that route, in both versions, so it does not import keys.

Use the HTTP API instead. The [API reference]({{ site.baseurl }}/api.html) has all routes.

## Moving to TDX

[Moving from the SGX version]({{ site.baseurl }}/moving-from-sgx/) lists what changed for a caller and for an operator.
