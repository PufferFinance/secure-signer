---
layout: default
title: API reference
nav_order: 9
---

# API reference

The [full API reference]({{ site.baseurl }}/api.html) lists every route of the three programs, with the request and answer formats. It is built from [`resources/openapi.yaml`](https://github.com/PufferFinance/secure-signer/blob/main/resources/openapi.yaml) in the repository.

Each program has only its own routes:

| Program | Routes |
| --- | --- |
| [secure-signer]({{ site.baseurl }}/programs/secure-signer/) | `POST /eth/v1/keygen/bls`, `GET /eth/v1/keystores`, `POST` and `GET /eth/v1/keygen/secp256k1`, `POST /api/v1/eth2/sign/{bls_pk_hex}`, `POST /api/v1/eth2/deposit`, `GET /upcheck` |
| [validator]({{ site.baseurl }}/programs/validator/) | `POST /bls/v1/keygen`, `GET /eth/v1/keystores`, `GET /api/v1/eth2/publicKeys`, `POST /api/v1/eth2/sign/{bls_pk_hex}`, `GET /upcheck` |
| [guardian]({{ site.baseurl }}/programs/guardian/) | `POST` and `GET /eth/v1/keygen`, `POST /guardian/v1/validate-custody`, `POST /guardian/v1/sign-exit`, `GET /upcheck` |

The programs do not check who calls them. Let only your own systems reach their ports.
{: .warning }
