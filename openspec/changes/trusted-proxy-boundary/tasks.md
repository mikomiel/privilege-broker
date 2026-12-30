Each task is one pull request of at most about 400 net lines, with its tests and documentation, unless it says otherwise. Each needs a public-content scan, exact-head CI, an independent review of the exact head and a human merge. All tasks refer to [issue #289](https://github.com/mikomiel/privilege-broker/issues/289). Source merge, deployment and runtime acceptance are separate.

## 1. Proof

- [ ] 1.1 Run all test steps of the design, also the firewall, namespace, enrollment and approval steps, on a disposable host. Record the Podman version, the network backend and each result in the issue. No pull request. If a step fails, stop and revise the design. [Issue #289](https://github.com/mikomiel/privilege-broker/issues/289)

## 2. Source

- [ ] 2.1 In `client_address_key`, treat a connection without a peer address as not loopback. Add the refusal tests of the design for peers, ranges and forwarded headers, for PVE and UniFi. State in `docs/first-installation.md` that the TLS proxy is trusted for the approval page, also with host networking. Does not depend on 1.1. [Issue #289](https://github.com/mikomiel/privilege-broker/issues/289)
- [ ] 2.2 Add the sample pod definition with the present sample proxy. Add static tests for the shared namespace (`net` only), the two application containers and the published ports. Needs 1.1. [Issue #289](https://github.com/mikomiel/privilege-broker/issues/289)
- [ ] 2.3 Document the arrangement: who can assert an identity, the two application containers and the infra container, the source address check, the forward rule of the firewall, the commands for enrollment and the public lease key, the limits for metrics and IPv6, unsupported `UVICORN_UDS` and `UVICORN_FD`, and the return to host networking. Needs 2.2. [Issue #289](https://github.com/mikomiel/privilege-broker/issues/289)

## 3. Acceptance

- [ ] 3.1 Repeat the test steps with the released image and the sample files. Keep this runtime evidence apart from CI results. Needs 2.3 and a release. [Issue #289](https://github.com/mikomiel/privilege-broker/issues/289)
