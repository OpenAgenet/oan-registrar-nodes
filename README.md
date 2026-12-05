# OAN Registrar Node

[English](README.md) | [简体中文](README.zh-CN.md)

Registrar service workspace for OpenAgenet (OAN). A Registrar accepts resource
and controller registrations, validates identity and authorization evidence,
issues registration credentials, and submits verified resource packages to
Root for publication.

Registrar is the write-facing boundary between resource owners and the OAN
publication network. It turns a user-controlled identity, DID Document,
resource description, proof material, and optional controller authorization
into a normalized package that Root can verify without trusting the submitter's
local environment.

The service also owns the operational lifecycle of the registration credential.
It can expose the current credential under the registered access policy,
publish status, revoke a credential, track revocation delivery, and issue a new
credential without changing the resource DID. This lets applications distinguish
resource identity continuity from the validity of one particular credential.

Node operators deploy a Registrar with an explicit authorized-domain scope and
its own OAN infrastructure identity. After Root starts, the Registrar presents
its Root authorization VC in a connection-bound VP before it participates in
the network. Community users normally interact with Registrar through the SDK,
Community Skill, or website Register page.

This repository owns:

- `registrar-node`

Shared protocol, crypto, storage, and service-security crates live in the
sibling `oan-protocol-common` repository.

## Service Role

The Registrar node is where builders submit Agent Service, Skill, MCP Server,
and Tool/API resources. It supports governance-aware admission by combining its
own authorized-domain scope with DID-control checks and Root verification. It
also exposes metadata assistance used by the official website Register page and
community skill.

## Current Capabilities

- registration of Agent Service, Skill, MCP Server, and Tool/API resources
- self-controlled and controller-authorized registration workflows
- DID continuity, resource proof, metadata, and authorized-domain validation
- W3C VC registration credential issuance with Ed25519 or ML-DSA-44
- registration credential status, retrieval, reissuance, and revocation
- durable lifecycle records and delivery status for revocation publication
- VP-based admission to Root with Ed25519, SM2, or ML-DSA-44 presentations
- capability-tree, tag normalization, domain catalog, and registration hints
- typed configuration with offline validation and redacted inspection

These capabilities form a complete registration pipeline:

1. normalize and validate the submitted DID Document and resource metadata;
2. verify resource control, optional controller authority, proof digests,
   version continuity, and authorized-domain coverage;
3. construct the Root-facing package and submit it through the protected
   service path;
4. persist the local resource, credential, controller, and delivery records;
5. expose status and credential access to authorized callers while assisting
   future updates, revocation, and reissuance.

The metadata assistance APIs reuse the current Root capability tree and
Registrar domain catalog. They can suggest or normalize tags, identify missing
registration facts, and improve descriptions, but the resource owner remains
responsible for endpoints, authorization claims, licenses, maintainers, and
other authoritative facts.

Credential issuance and node admission are deliberately separate. The
Registrar may issue a resource registration VC using the configured Ed25519 or
ML-DSA-44 suite, while its own VP admission to Root can independently negotiate
Ed25519, SM2, or ML-DSA-44 according to the node identity and Root policy.

Key routes implemented by `services/registrar-node` include:

- `GET /health`
- `GET /ready`
- `GET /registrar/did`
- `GET /registrar/status`
- `GET /registrar/stats`
- `GET /registrar/root-authorization`
- `POST /resources/register`
- `POST /resources/submit`
- `GET /resources`
- `GET /resources/{did}`
- `GET /resources/{did}/status`
- `POST /resources/{did}/registration-credential`
- `POST /resources/{did}/registration-credential/issue`
- `GET /credentials/{status_id}/status`
- `POST /credentials/{credential_id}/revoke`
- `GET /capability-tree`
- `POST /capability-tags/suggest`
- `POST /capability-tags/normalize`
- `GET /registration/domain-catalog`
- `POST /registration/suggestions`

For public browser workflows, the official website gateway exposes the current
registration route at `https://www.openagenet.xyz/resources/register`.

## Internal Module Map

`services/registrar-node/src/main.rs` retains CLI parsing, runtime construction,
listener startup, and shutdown control. `app` assembles the existing router and
shared state; `registration` owns the registration transaction and upstream
submission path; `controller_index` owns controller continuity projections;
`catalog` owns capability and domain assistance; `status`, configuration, and
error modules retain their supporting responsibilities. The private `tests`
module preserves the original in-process test inventory. No public library API,
wire contract, database schema, or cross-repository source dependency is added.

## Configuration

```powershell
registrar-node --config services/registrar-node/config.example.toml check-config
registrar-node --config services/registrar-node/config.example.toml print-effective-config
```

The service reads one UTF-8 TOML file. Scalar environment overrides use the
`OAN_REGISTRAR__...` prefix. Offline checks reject unknown fields and invalid
runtime, admission, credential-issuance, and revocation settings before the
service opens its database or contacts Root.

## Build and Test

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace -j 1
```

Full-network integration tests, deployment gates, and benchmarks are maintained
separately by official operators. Lightweight developer scenarios live in
`oan-examples`. Service-node identity material should be provided by the
operator for each deployment; this repository does not own private node
identity material.

## License

This core service repository is licensed under `Apache-2.0`. Brand and
official-node identity rights are reserved separately.
