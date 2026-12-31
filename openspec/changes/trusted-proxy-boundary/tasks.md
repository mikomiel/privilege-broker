Each task is one pull request of at most about 400 net lines, with its tests and documentation, unless it says otherwise. Each needs a public-content scan, exact-head CI, an independent review of the exact head and a human merge. All tasks refer to [issue #289](https://github.com/mikomiel/privilege-broker/issues/289). Source merge, deployment and runtime acceptance are separate.

## 1. Proof

- [ ] 1.1 Run the numbered test steps of the design on a disposable host with Podman 5.0 or later. Record the Podman version, the network backend, the firewall driver and each result in the issue. No pull request. If a step fails, stop and revise the design. [Issue #289](https://github.com/mikomiel/privilege-broker/issues/289)

## 2. Source

- [ ] 2.1 In `client_address_key`, treat a connection without a peer address as not loopback. Add the refusal tests of the design for peers, ranges and forwarded headers, for PVE, its executors, the read lane and UniFi. State in `docs/first-installation.md` that the TLS proxy is trusted for the approval page, also with host networking, with the effect on admin changes and the check after an incident. Does not depend on 1.1. [Issue #289](https://github.com/mikomiel/privilege-broker/issues/289)
- [ ] 2.2 Add the sample pod as Quadlet pod and container unit files (Podman 5.0 or later) with the present nginx sample and hardening. Start the units once on the test host and check that they share only the network namespace. Add static tests for the shared namespace (`net` only), the two application containers, the hardening and the published ports. Needs 1.1. [Issue #289](https://github.com/mikomiel/privilege-broker/issues/289)
- [ ] 2.3 Document the arrangement in `docs/configuration.md`, `docs/first-installation.md` and `docs/updater.md`: who can assert an identity, the two application containers and the infra container, nginx as the tested proxy and the header rules for another proxy, the source address check and the port 8443 check from the agent host, the persistent forward rule and the unsupported firewalld setting, the commands for enrollment and the public lease key, what the pod does not support, the `https://` notification URL with a delivery check, unsupported `UVICORN_UDS` and `UVICORN_FD`, the updater needs (Podman 5.0 or later, unit names) and the return to host networking. Say that the updater is not tested in the pod until 3.1 passes. Needs 2.2. [Issue #289](https://github.com/mikomiel/privilege-broker/issues/289)

## 3. Acceptance

- [ ] 3.1 Repeat the test steps with the released image and the sample files. Then, from an installed older release, run the updater acceptance of the design with the unit files. Keep this runtime evidence apart from CI results. Needs 2.3, an older release and a newer release. [Issue #289](https://github.com/mikomiel/privilege-broker/issues/289)
