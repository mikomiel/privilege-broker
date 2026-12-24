Each task is one pull request of at most 400 net lines, with its tests and documentation. Each needs a public-content scan, exact-head CI, an independent review of the exact head and a human merge. The author checks each source reference of the design at the current `main` first. All tasks refer to [issue #142](https://github.com/mikomiel/privilege-broker/issues/142).

## 1. Service

- [ ] 1.1 Add the closed state. Test every route of the application, both monitoring pages with and without the token, a file that appears and disappears while the service runs, and a start with the file. Test it with the built image in CI. [Issue #142](https://github.com/mikomiel/privilege-broker/issues/142)
- [ ] 1.2 Add `privilege-broker-state` with `in-progress`, `backup` and `ready`, and use `backup` in the upgrade guide. Make `ready` a separate pull request if this one is too large. Test each state of both providers before and after its deadline, an old claim without a result, changes that are only in the `-wal` file, a damaged database, a closed output, a missing token and a reply of 503. [Issue #142](https://github.com/mikomiel/privilege-broker/issues/142)

## 2. Check

- [ ] 2.1 Add `privilege-broker-updater check`. Test each refused file content, owner and mode, each version order, the digest of the release and of the platform, each failure and the time limit of `cosign`, a closed service, that no command that changes something runs, and that the module imports only the standard library. [Issue #142](https://github.com/mikomiel/privilege-broker/issues/142)
- [ ] 2.2 Add the sample service and timer, and the guide for the consent file, the installation without dependencies and the pinned `cosign`. Test that the sample unit uses the options and the status of the program. [Issue #142](https://github.com/mikomiel/privilege-broker/issues/142)
- [ ] 2.3 In a separate pull request that the operator merges, add a CI job without a token that calls the check function of the updater with the pinned `cosign` for one public release, and with a wrong version for the same digest. [Issue #142](https://github.com/mikomiel/privilege-broker/issues/142)

## 3. Exchange

- [ ] 3.1 Add the state file, the lock, the closed file and the replacement of the database, without a command that uses them. Test a stop after each write, a link in the place of each file, a database that belongs to root, the mode, old `-wal` and `-shm` files, and the order of the syncs. [Issue #142](https://github.com/mikomiel/privilege-broker/issues/142)
- [ ] 3.2 Add the steps until the backup and the phase `open`, without a command that uses them. Test with substitutes for the host programs: a failure and the time limit of each command, a backup that is too large, work in progress, and a service that a person closed. Needs 1.2, 2.1 and 3.1. [Issue #142](https://github.com/mikomiel/privilege-broker/issues/142)
- [ ] 3.3 Add the trial, the return and the command `apply` with `--retry`. Test an end of the process before and after each step, also in a return, a trial in which `closed` disappears, a digest that failed, and a used start limit. Test that no order of these events puts back a backup after the service opened. Needs 3.2. [Issue #142](https://github.com/mikomiel/privilege-broker/issues/142)
- [ ] 3.4 Add a repeatable trial on a disposable host with real systemd and Podman, and the guide for the first setup and the manual recovery. Try an update, a version that does not start, a version that is not ready, a schema change with a return, and a restart of the host in the trial. Follow the manual recovery and a manual return once without the updater, and then start the timer again. Needs 3.3. [Issue #142](https://github.com/mikomiel/privilege-broker/issues/142)

The passkey approval is a separate change after [issue #141](https://github.com/mikomiel/privilege-broker/issues/141). It replaces only the function that returns the approved release. The installation on a broker host, the source of the consent file and the alert are separate work that the deployer does. Source tests do not prove that an update of a deployment works.
