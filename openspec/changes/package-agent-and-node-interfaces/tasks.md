## 1. Installable dispatcher

- [x] 1.1 Reduce the base dependencies to `cryptography`, add the `server` extra, and install it in the image and in the development environment. Test that the base modules import without the server packages. [Issue #101](https://github.com/mikomiel/privilege-broker/issues/101)
- [x] 1.2 Add the `privilege-broker-dispatcher` command, the sample wrapper, sshd, systemd and sudo files, and the node install guide. Test that the sample sudo rules equal the grants of the sample policy. [Issue #101](https://github.com/mikomiel/privilege-broker/issues/101)
- [x] 1.3 Add a repeatable check that installs the wheel in a clean container, dispatches one synthetic operation through the sample files without a network, and refuses to run a replay. [Issue #101](https://github.com/mikomiel/privilege-broker/issues/101)

## 2. MCP server

- [ ] 2.1 Add the `mcp` extra and the `privilege-broker-mcp` command with stdio and loopback HTTP. Test the token, `Host` and `Origin` refusals, the loopback restriction and the token-file permissions. [Issue #102](https://github.com/mikomiel/privilege-broker/issues/102)
- [ ] 2.2 Test the refusal, uncertain and masked error results of both tools. [Issue #102](https://github.com/mikomiel/privilege-broker/issues/102)
- [ ] 2.3 Measure the memory of the finished server in both modes and document it with the setup. [Issue #102](https://github.com/mikomiel/privilege-broker/issues/102)
- [ ] 2.4 Add the agent skill for request, wait and verification. [Issue #102](https://github.com/mikomiel/privilege-broker/issues/102)

## 3. Acceptance

- [ ] 3.1 Pass the public-content scans, exact-head CI and independent review for each pull request. [Issue #101](https://github.com/mikomiel/privilege-broker/issues/101), [issue #102](https://github.com/mikomiel/privilege-broker/issues/102)

Consumer cutover and runtime acceptance on a real node are separate work that the operator authorizes.
