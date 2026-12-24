## 1. Installable dispatcher

- [x] 1.1 Reduce the base dependencies to `cryptography`, add the `server` extra, and install it in the image and in the development environment. Test that the base modules import without the server packages. [Issue #101](https://github.com/mikomiel/privilege-broker/issues/101)
- [x] 1.2 Add the `privilege-broker-dispatcher` command, the sample wrapper, sshd, systemd and sudo files, and the node install guide. Test that the sample sudo rules equal the grants of the sample policy. [Issue #101](https://github.com/mikomiel/privilege-broker/issues/101)
- [x] 1.3 Add a repeatable check that installs the wheel in a clean container, dispatches one synthetic operation through the sample files without a network, and refuses to run a replay. [Issue #101](https://github.com/mikomiel/privilege-broker/issues/101)

## 2. MCP server

- [ ] 2.1 Add the `privilege-broker-bridge` command, the shared frame vectors, the wrapper, and the sudo and SSH examples. Test the frame refusals, the outcome of each bridge failure and the key and input files. [Issue #102](https://github.com/mikomiel/privilege-broker/issues/102)
- [x] 2.2 In a separate pull request that the operator merges, add the Go checks and Dependabot for Go modules. [Issue #102](https://github.com/mikomiel/privilege-broker/issues/102)
- [ ] 2.3 Add the Go server with both tools. Test it with the shared vectors and with commands that stop, wait, print too much or give an invalid reply. [Issue #102](https://github.com/mikomiel/privilege-broker/issues/102)
- [ ] 2.4 Test the server against the real bridge command and a synthetic broker, measure the memory of the finished server, and document the three placements. [Issue #102](https://github.com/mikomiel/privilege-broker/issues/102)
- [ ] 2.5 In a separate pull request that the operator merges, build the binaries and attach them to the release with checksums and attestations. [Issue #102](https://github.com/mikomiel/privilege-broker/issues/102)
- [ ] 2.6 Add the agent skill for request, wait and verification. [Issue #102](https://github.com/mikomiel/privilege-broker/issues/102)
- [ ] 2.7 After task 2.2 is merged, the maintainer makes `go` a required check and adds Go to the CodeQL default setup. [Issue #102](https://github.com/mikomiel/privilege-broker/issues/102)

## 3. Acceptance

- [ ] 3.1 Pass the public-content scans, exact-head CI and independent review for each pull request. [Issue #101](https://github.com/mikomiel/privilege-broker/issues/101), [issue #102](https://github.com/mikomiel/privilege-broker/issues/102)

Consumer cutover and runtime acceptance on a real node are separate work that the operator authorizes.
