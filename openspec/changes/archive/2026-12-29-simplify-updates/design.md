## Context

[`docs/updater.md`](../../../../docs/updater.md) and the [`broker-update`](../../../specs/broker-update/spec.md) specification describe the present updater. The consent stays one line in a file of root. This change adds a way to write that line and ways to find failures earlier. The exchange, the trial and the return stay.

## Decisions

### 1. `approve` writes the present consent

`approve X.Y.Z` needs root and a terminal. Its steps are:

1. Refuse a version that is older than the running one.
2. `cosign` resolves the tag `X.Y.Z` and verifies the attestation with the identity of the release workflow for exactly `vX.Y.Z`. The digest is the subject of the signed statement, never an unsigned reply of the registry. Without exactly one digest, refuse and ask for `--digest`.
3. Run the present `verify_attestation` for this digest.
4. Pull the image by the digest, and ask it for the schema steps (part 3).
5. Show the running and the new version, the link to the release notes and the schema change. Ask for a confirmation.
6. Write the consent file atomically, owned by root, in the present format.
7. Unless `--later`, start `privilege-broker-updater.service` and wait.

The options for the paths and names have the values of the sample units as defaults. With `--digest`, the updater verifies that digest for the version, and refuses it if the tag gives exactly one other digest.

A decline writes nothing. The pulled image can stay in the image storage, which changes no tag and no service.

A success status of the unit is not proof of an update: status 3 also counts as success, and a start can join a run that began before the new consent. `approve` reports from the running release.

**Trust boundary.** Root on the broker host is the trust boundary. The terminal check prevents an accident, for example a timer or a script that calls `approve`. It does not stop a root process, which can allocate a terminal or write the consent file itself.

### 2. One settings reader

The service start and `check-config` call the same function. No second validator exists. It reads the settings, the policy and the key and token files that the start reads, and returns before the database opens. `check-config` uses no network. Its messages name the setting or the file, never a value. The present messages of the start must be checked for this, because some policy errors contain names from the policy file.

The updater runs `check-config` after the pull and before the work check, in a container of the new image without network access, with the environment and the volumes that the new service container will get, not those that only the running container has. No value of a setting goes into the arguments of a process or into a message.

A failure leaves the service open and unchanged. It is not an attempt of the digest, so the next run tries again after the correction. An image without the command cannot be checked: the updater says so and continues, and the closed trial still protects.

### 3. `schema` asks the image

`privilege-broker-state schema --database FILE` opens the database read only and prints its step and the step that the image knows, also when the database is newer. The updater still reads no table. `approve` runs it with the new image, in a container without network access. If that image does not have the command, `approve` says that the schema change is not known.

### 4. `doctor`

It checks Podman, `cosign`, the unit, the tag, the database path, the token for `/ready`, the free space and the permissions. It runs every check that it can, and prints for each failure one command or one setting that corrects it. It changes no file, image, tag or unit. Status 0 means that every check passed.

### 5. Installation and release notes

The first installation uses `examples/updater/privilege-broker.container` and `localhost/privilege-broker:current`. The deployer keeps the settings, keys, policy, proxy and placement.

The release workflow adds the image digest to the draft release before it publishes it. A second run of a failed release does not add it twice. The digest in the notes is a second source for a comparison, not a consent.

## Failure and rollback

An invalid setting and a wrong attestation stop before the service closes. A version that does not start returns through the present trial. Without the new commands, a person writes the consent file and starts the updater unit as today.

## Answered questions

- **`cosign` and the tag.** Checked on 2026-12-27 with `cosign` 3.1.7 and the public release 0.12.0: `verify-attestation` for the tag prints one signed statement, whose subject has the digest. The same call with the identity of 0.11.0 fails.
- **A digest that had its attempt.** `apply` refuses it without `--retry`. `approve` says so, writes nothing and names that command.
- **Where the digest is added.** A step in the release workflow of this repository, which reads the digest from the version tag and verifies its attestation. It needs no change of the shared release actions.
- **Source of the settings for `check-config`.** The updater reads `--env`, `--env-file`, `--volume`, `--secret` and `--security-opt` from `Config.CreateCommand` of the running container. Podman 5.4.2 gives this field for the sample Quadlet file. There is no `--env-file` option of the updater. For an option that it cannot repeat, the updater says that the check did not run. A change of the unit that is not yet applied to a container is not in this field.
