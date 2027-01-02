# Changelog

## [0.19.0](https://github.com/mikomiel/privilege-broker/compare/v0.18.0...v0.19.0) (2027-01-02)


### Features

* **config:** read two more secrets from files of a secret manager ([#490](https://github.com/mikomiel/privilege-broker/issues/490)) ([ec28fd4](https://github.com/mikomiel/privilege-broker/commit/ec28fd4beecee50bde664bbb5c587f57d0135feb))
* **mcp:** add direct-mTLS stdio broker client mode ([#504](https://github.com/mikomiel/privilege-broker/issues/504)) ([ef301d5](https://github.com/mikomiel/privilege-broker/commit/ef301d51b9c292e8e70f57137e3d009db7d7d41b))
* **mcp:** add pve_mutation_list in direct mode and update docs ([#505](https://github.com/mikomiel/privilege-broker/issues/505)) ([26c2fb6](https://github.com/mikomiel/privilege-broker/commit/26c2fb6055bd72239c7341afb69a619825f3b8d3))
* **mcp:** name the outcome of a failed call ([#485](https://github.com/mikomiel/privilege-broker/issues/485)) ([0121375](https://github.com/mikomiel/privilege-broker/commit/0121375afcda9a17d542489e2761cb1501127408))
* **pve:** add broker pull execution mode and digest-bound approval ([#503](https://github.com/mikomiel/privilege-broker/issues/503)) ([904ca8e](https://github.com/mikomiel/privilege-broker/commit/904ca8ef0428bd521be4f675e2bc544dacf584a1))
* **pve:** add pull executor CLI (--check/--version) and API-only backend ([#496](https://github.com/mikomiel/privilege-broker/issues/496)) ([fb12b95](https://github.com/mikomiel/privilege-broker/commit/fb12b951676a9eb6171e3ffcc2066ecf2cd011f7))
* **pve:** add pull executor loop, --once, and sd_notify ([#499](https://github.com/mikomiel/privilege-broker/issues/499)) ([32e9fa4](https://github.com/mikomiel/privilege-broker/commit/32e9fa47d552fb639b69a75123f2c626580e9694))
* **pve:** add the broker client of the pull executor ([#487](https://github.com/mikomiel/privilege-broker/issues/487)) ([e16c00b](https://github.com/mikomiel/privilege-broker/commit/e16c00b3803ed78e72093ae58ee278c15f4d928f))
* **pve:** filter the request list by status ([#491](https://github.com/mikomiel/privilege-broker/issues/491)) ([a425215](https://github.com/mikomiel/privilege-broker/commit/a4252151dfcd890d8c5e0423e6a9bd4df502d39b))
* **updater:** support optional --github-token-file for GitHub API calls ([#462](https://github.com/mikomiel/privilege-broker/issues/462)) ([a929017](https://github.com/mikomiel/privilege-broker/commit/a929017d79906522a533863bd1f4833ad962b7cf))


### Bug Fixes

* **container:** exit 0 on SIGTERM without self-signal under AppArmor ([#495](https://github.com/mikomiel/privilege-broker/issues/495)) ([8ad58fc](https://github.com/mikomiel/privilege-broker/commit/8ad58fcba53accf845a08a6173b888f83fbf9c83))
* **dispatcher:** check the lease expiry again after the claim ([#482](https://github.com/mikomiel/privilege-broker/issues/482)) ([eadf932](https://github.com/mikomiel/privilege-broker/commit/eadf932b83d94070da6b0bf2cd0d81c3730fd891))
* **updater:** correct three results after a failed or wrong run ([#489](https://github.com/mikomiel/privilege-broker/issues/489)) ([a710a36](https://github.com/mikomiel/privilege-broker/commit/a710a365d85c019c4bad7faee3f1d2758919d885))
* **worker:** check each SSH target in one place ([#486](https://github.com/mikomiel/privilege-broker/issues/486)) ([f2611ca](https://github.com/mikomiel/privilege-broker/commit/f2611caa8f8b89f3de3870a9fe17406d98ead423))
* **worker:** read no code from a refusal with duplicate names ([#492](https://github.com/mikomiel/privilege-broker/issues/492)) ([6dd3a16](https://github.com/mikomiel/privilege-broker/commit/6dd3a16e52fb2e26c8942dec1d41fb3283572f5a))

## [0.18.0](https://github.com/mikomiel/privilege-broker/compare/v0.17.0...v0.18.0) (2027-01-01)


### Features

* **pve:** add the offline core of the pull executor ([#475](https://github.com/mikomiel/privilege-broker/issues/475)) ([fc4c4be](https://github.com/mikomiel/privilege-broker/commit/fc4c4beabcb7b7f997e4ad270da46a16c59e1ac6))
* **pve:** list the caller's own requests ([#474](https://github.com/mikomiel/privilege-broker/issues/474)) ([b07300b](https://github.com/mikomiel/privilege-broker/commit/b07300b1ad88f0175000612414fe80a94aca5661))
* **pve:** read guest configuration, snapshots and tasks ([#472](https://github.com/mikomiel/privilege-broker/issues/472)) ([2eec992](https://github.com/mikomiel/privilege-broker/commit/2eec9926e01cb7958df8de5d74b1cb450d06e14f))
* **updater:** show the checked versions in doctor ([#465](https://github.com/mikomiel/privilege-broker/issues/465)) ([00fca22](https://github.com/mikomiel/privilege-broker/commit/00fca22415796ade04264d416d111c5d76e3c572))


### Bug Fixes

* **updater:** repeat a failed attestation check up to three times ([#464](https://github.com/mikomiel/privilege-broker/issues/464)) ([e5911b2](https://github.com/mikomiel/privilege-broker/commit/e5911b2d224880a97cad8c27a83fda5ec187fa5b))
* **worker:** poll before a contact that is due at the same time ([#471](https://github.com/mikomiel/privilege-broker/issues/471)) ([e3f99a7](https://github.com/mikomiel/privilege-broker/commit/e3f99a7bb4a30297eea894ccb252e8b598eb858e))

## [0.17.0](https://github.com/mikomiel/privilege-broker/compare/v0.16.0...v0.17.0) (2026-12-31)


### Features

* hold the approval of a sensitive operation for a short time ([#451](https://github.com/mikomiel/privilege-broker/issues/451)) ([e8a9391](https://github.com/mikomiel/privilege-broker/commit/e8a9391ad10d0d263416dec173ab6ecc8bb7aff6))
* **notify:** send the notifications through an Apprise API server ([#454](https://github.com/mikomiel/privilege-broker/issues/454)) ([f894681](https://github.com/mikomiel/privilege-broker/commit/f89468141fc2d35944c5dc1b8d8d6294a33072c7))
* **pve:** add the foundation of the read lane ([#435](https://github.com/mikomiel/privilege-broker/issues/435)) ([259f1b2](https://github.com/mikomiel/privilege-broker/commit/259f1b2b95112495b900af8770833a600c8bcf81)), refs [#398](https://github.com/mikomiel/privilege-broker/issues/398)
* **pve:** compare the policy files of the broker and a dispatcher ([#433](https://github.com/mikomiel/privilege-broker/issues/433)) ([52de3cd](https://github.com/mikomiel/privilege-broker/commit/52de3cdb505335b32320e8476e6c4c715029102b)), refs [#412](https://github.com/mikomiel/privilege-broker/issues/412)
* **pve:** let an executor find and claim an approved request once ([#442](https://github.com/mikomiel/privilege-broker/issues/442)) ([589285f](https://github.com/mikomiel/privilege-broker/commit/589285f5c85838e846bae416dc9f16b7f5796820)), refs [#395](https://github.com/mikomiel/privilege-broker/issues/395)
* **pve:** let an executor recover its claim and report the result ([#444](https://github.com/mikomiel/privilege-broker/issues/444)) ([b210aea](https://github.com/mikomiel/privilege-broker/commit/b210aea6ec30aebf666ff333ac1a305c33723dee))
* **pve:** read a claimed request as picked up everywhere ([#434](https://github.com/mikomiel/privilege-broker/issues/434)) ([42fe612](https://github.com/mikomiel/privilege-broker/commit/42fe612dee3e1657b0547ef3843bc89b3245d628))
* **pve:** read R0 metadata from the PVE API for the read lane ([#443](https://github.com/mikomiel/privilege-broker/issues/443)) ([cb11a8f](https://github.com/mikomiel/privilege-broker/commit/cb11a8f0710d2a92fcbd88d3870c9979475c44a3)), refs [#398](https://github.com/mikomiel/privilege-broker/issues/398)
* **pve:** serve the metadata reads with a separate process ([#450](https://github.com/mikomiel/privilege-broker/issues/450)) ([fff37d0](https://github.com/mikomiel/privilege-broker/commit/fff37d00fbdac79f31264b73ba94773f086cdbe6))
* **ui:** let an admin withdraw an approval before its pickup ([#446](https://github.com/mikomiel/privilege-broker/issues/446)) ([848cc87](https://github.com/mikomiel/privilege-broker/commit/848cc877f35556efa16ca3f762992fe08a3f47a3))

## [0.16.0](https://github.com/mikomiel/privilege-broker/compare/v0.15.0...v0.16.0) (2026-12-30)


### Features

* **pve:** add Policy v3 schema, canonical policy_revision, and EXCLUDED_ACTIONS ([#418](https://github.com/mikomiel/privilege-broker/issues/418)) ([32979f8](https://github.com/mikomiel/privilege-broker/commit/32979f85e26c330b89fd32eddeb3131ab9fc1ec3)), refs [#394](https://github.com/mikomiel/privilege-broker/issues/394)
* **pve:** add step-16 pull schema, pve-grant-v1, and pull expiry alignment ([#417](https://github.com/mikomiel/privilege-broker/issues/417)) ([fb36fde](https://github.com/mikomiel/privilege-broker/commit/fb36fde437e4571b3e44fe038e64800b9cfaa72a))


### Bug Fixes

* **ui:** find PVE requests with uppercase letters outside ASCII ([#427](https://github.com/mikomiel/privilege-broker/issues/427)) ([ab0addd](https://github.com/mikomiel/privilege-broker/commit/ab0addd35cc06efd095b0aec34e59239dfec2ecf)), refs [#422](https://github.com/mikomiel/privilege-broker/issues/422)
* **ui:** keep a filter change during a refresh and show a failed one ([#428](https://github.com/mikomiel/privilege-broker/issues/428)) ([216ac42](https://github.com/mikomiel/privilege-broker/commit/216ac42e61f5ff85863aa5a35f43e5d08fd91abc)), refs [#423](https://github.com/mikomiel/privilege-broker/issues/423)

## [0.15.0](https://github.com/mikomiel/privilege-broker/compare/v0.14.0...v0.15.0) (2026-12-28)


### Features

* **updater:** check the lease key and the worker after an update ([#365](https://github.com/mikomiel/privilege-broker/issues/365)) ([1f51ea7](https://github.com/mikomiel/privilege-broker/commit/1f51ea7cdf879838414a174cf95520e97276ac92)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **version:** recognize unifi-mcp and unifi-executor in Component-Version ([#374](https://github.com/mikomiel/privilege-broker/issues/374)) ([1616a64](https://github.com/mikomiel/privilege-broker/commit/1616a64ea7f0a4355f148c6602d48596b5be1ed3)), refs [#369](https://github.com/mikomiel/privilege-broker/issues/369)
* **worker:** contact the broker regularly also without a request ([#367](https://github.com/mikomiel/privilege-broker/issues/367)) ([ff09426](https://github.com/mikomiel/privilege-broker/commit/ff09426a90ca52cba45e1d73669344e56aaf6034)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)


### Bug Fixes

* **dispatcher,updater:** keep --check side-effect-free and harden wrapper/input checks ([#383](https://github.com/mikomiel/privilege-broker/issues/383)) ([7afbe70](https://github.com/mikomiel/privilege-broker/commit/7afbe70ade07de5ff9929f0b617928adb478532e))
* **updater:** align systemd unit sandbox and managed-directory checks ([#389](https://github.com/mikomiel/privilege-broker/issues/389)) ([ad6928f](https://github.com/mikomiel/privilege-broker/commit/ad6928fe85bc8df990ff17ae968f19088a9b48f7))
* **updater:** forward lowercase proxy env, harden redaction, and reject negative seen ([#385](https://github.com/mikomiel/privilege-broker/issues/385)) ([81906da](https://github.com/mikomiel/privilege-broker/commit/81906da3ae17e3cb4209c0eae43a096ebbc57b80))
* **updater:** keep database and backup consistent during trial recovery ([#382](https://github.com/mikomiel/privilege-broker/issues/382)) ([74359b3](https://github.com/mikomiel/privilege-broker/commit/74359b331de7b8968a198432d27a5610ab2a2396)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** validate consent paths and tool HOME before running tools ([#390](https://github.com/mikomiel/privilege-broker/issues/390)) ([a49c7e8](https://github.com/mikomiel/privilege-broker/commit/a49c7e886ac783c13079eb784895fe34a678379e)), refs [#375](https://github.com/mikomiel/privilege-broker/issues/375) [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **version:** record Component-Version only on authorized provider calls ([#379](https://github.com/mikomiel/privilege-broker/issues/379)) ([7c89011](https://github.com/mikomiel/privilege-broker/commit/7c890115c18bfa86aab8d037040f855a2a9c8c36)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)

## [0.14.0](https://github.com/mikomiel/privilege-broker/compare/v0.13.0...v0.14.0) (2026-12-28)


### Features

* **release:** attach the wheels for an installation without an index ([#341](https://github.com/mikomiel/privilege-broker/issues/341)) ([0a2e9db](https://github.com/mikomiel/privilege-broker/commit/0a2e9dbc1477477b1bc970cb8a9b867fb087420f))
* **updater:** build one directory for each version ([#350](https://github.com/mikomiel/privilege-broker/issues/350)) ([8e18593](https://github.com/mikomiel/privilege-broker/commit/8e18593dae72b17e3533769a9f05bef0cd4e9ab2)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** check that the programs of a new version start ([#351](https://github.com/mikomiel/privilege-broker/issues/351)) ([90d7a81](https://github.com/mikomiel/privilege-broker/commit/90d7a817ca7c78bb560539fea9be61c8dfa6a9f7)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** check the dispatcher of a node before an update ([#355](https://github.com/mikomiel/privilege-broker/issues/355)) ([073d0f6](https://github.com/mikomiel/privilege-broker/commit/073d0f6722cbb53a86f6318d8b0da229272bb8d7)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** exchange the version of the components and go back ([#352](https://github.com/mikomiel/privilege-broker/issues/352)) ([118f2fc](https://github.com/mikomiel/privilege-broker/commit/118f2fc63abfb0360fe2571c95fa64ea91a0c171)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** install another version of the updater with self-upgrade ([#357](https://github.com/mikomiel/privilege-broker/issues/357)) ([2fe13bd](https://github.com/mikomiel/privilege-broker/commit/2fe13bd6ae0e16e5695352bff54b2d878fd06ebf)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** return to the other version and use copied files ([#354](https://github.com/mikomiel/privilege-broker/issues/354)) ([3b03ea5](https://github.com/mikomiel/privilege-broker/commit/3b03ea5fb06c444424973575b69cd553a76be63d)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** take release files from a directory and unpack them ([#349](https://github.com/mikomiel/privilege-broker/issues/349)) ([e3849a9](https://github.com/mikomiel/privilege-broker/commit/e3849a993836679e458bee90cb1e07fbed3fa6f0)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** tell about a newer release in check ([#347](https://github.com/mikomiel/privilege-broker/issues/347)) ([9d6c4de](https://github.com/mikomiel/privilege-broker/commit/9d6c4decd7b7f59715ffd145d853c016d5a562e4)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** update the components with upgrade ([#353](https://github.com/mikomiel/privilege-broker/issues/353)) ([3aadf31](https://github.com/mikomiel/privilege-broker/commit/3aadf3148c0257c26ea724a7baafac36079197a3)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)


### Bug Fixes

* **updater:** check the server, the worker unit and the wrapper first ([#361](https://github.com/mikomiel/privilege-broker/issues/361)) ([2b5f08a](https://github.com/mikomiel/privilege-broker/commit/2b5f08a62495af28a418be3396e2a735f7eff825)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** complete an interrupted update of the components ([#359](https://github.com/mikomiel/privilege-broker/issues/359)) ([075342d](https://github.com/mikomiel/privilege-broker/commit/075342d00fcd8e57f1bf7e244b179e0ef9d4260b)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** report an update that waits without a timer ([#360](https://github.com/mikomiel/privilege-broker/issues/360)) ([4c9db7c](https://github.com/mikomiel/privilege-broker/commit/4c9db7cbef0ab381ed6e9bb8909ad9578580285b)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)

## [0.13.0](https://github.com/mikomiel/privilege-broker/compare/v0.12.0...v0.13.0) (2026-12-27)


### Features

* **dispatcher:** test the settings and the claims without a request ([#344](https://github.com/mikomiel/privilege-broker/issues/344)) ([d062e3b](https://github.com/mikomiel/privilege-broker/commit/d062e3bee3edb2fbe18832293167b32628f3b6f2)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* show the version of the running service ([#332](https://github.com/mikomiel/privilege-broker/issues/332)) ([47a1478](https://github.com/mikomiel/privilege-broker/commit/47a1478cf06f56c4c569e6a97e715557940b010a)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* show the versions of the worker, the bridge and the MCP server ([#335](https://github.com/mikomiel/privilege-broker/issues/335)) ([06338ee](https://github.com/mikomiel/privilege-broker/commit/06338ee049b80ee051b8c1ace3dd251f58798903)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **state:** add check-config and schema to privilege-broker-state ([#333](https://github.com/mikomiel/privilege-broker/issues/333)) ([a7d44fa](https://github.com/mikomiel/privilege-broker/commit/a7d44fafc5b8361e608162ce601821d63a742506))
* **updater:** approve a version with one command ([#339](https://github.com/mikomiel/privilege-broker/issues/339)) ([f2f0da1](https://github.com/mikomiel/privilege-broker/commit/f2f0da1b84d51c55c7cb4149f8ffe39761b44857)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** check a host with doctor ([#343](https://github.com/mikomiel/privilege-broker/issues/343)) ([a9d424e](https://github.com/mikomiel/privilege-broker/commit/a9d424e42b841ed3e5ab194c250ba78095e187db)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** check the settings before the service closes ([#336](https://github.com/mikomiel/privilege-broker/issues/336)) ([2bc1af4](https://github.com/mikomiel/privilege-broker/commit/2bc1af4e113568a58b21795cdea7d03d6dff3d57)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **updater:** get the verified files of a release ([#342](https://github.com/mikomiel/privilege-broker/issues/342)) ([e7fad85](https://github.com/mikomiel/privilege-broker/commit/e7fad85dc8570f467bba2eb1b443375fefd1cc68)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)
* **worker:** test the settings without a start ([#340](https://github.com/mikomiel/privilege-broker/issues/340)) ([ba8e75d](https://github.com/mikomiel/privilege-broker/commit/ba8e75dd651b38d887db1dc36f440718edacb52c)), refs [#327](https://github.com/mikomiel/privilege-broker/issues/327)

## [0.12.0](https://github.com/mikomiel/privilege-broker/compare/v0.11.0...v0.12.0) (2026-12-27)


### Features

* **unifi:** add read-only GET /v1/unifi/requests endpoint ([#323](https://github.com/mikomiel/privilege-broker/issues/323)) ([17a9b50](https://github.com/mikomiel/privilege-broker/commit/17a9b50b6a78959de4aa9f8a51386a5141773bc0))
* **unifi:** add typed policy_batch proposal, capability gating, and batch results ([#326](https://github.com/mikomiel/privilege-broker/issues/326)) ([2788010](https://github.com/mikomiel/privilege-broker/commit/2788010291e7caa6e86f4262efa9d4371d5b58c5))

## [0.11.0](https://github.com/mikomiel/privilege-broker/compare/v0.10.0...v0.11.0) (2026-12-26)


### ⚠ BREAKING CHANGES

* the container listens on the port of UVICORN_PORT, which 0.10.0 ignored. Remove this variable before the upgrade if you do not want another port. A worker target with a bad port form stops the worker command at start.
* a redirect from the notification webhook is a failed delivery, and a request that repeats a trust header gets status 403. Put the final URL in the webhook file, and check a frontend that is not one of the examples.
* the service refuses more bad settings at start, for example an origin with a path or a yes/no setting with the value 1. Before the upgrade, compare your settings with the list in docs/upgrading.md.

### Features

* delete unused private keys of the worker after a day ([#307](https://github.com/mikomiel/privilege-broker/issues/307)) ([af7c9e1](https://github.com/mikomiel/privilege-broker/commit/af7c9e1faa1aaeadc027e8a529f981ae82b1e888)), refs [#294](https://github.com/mikomiel/privilege-broker/issues/294)
* let a target name its SSH port and the container its service port ([#315](https://github.com/mikomiel/privilege-broker/issues/315)) ([2c3fd15](https://github.com/mikomiel/privilege-broker/commit/2c3fd1529c9b3457848bf96f36cf80aff2395ace))
* need the enrollment key only while enrollment is on ([#314](https://github.com/mikomiel/privilege-broker/issues/314)) ([d5a56c5](https://github.com/mikomiel/privilege-broker/commit/d5a56c5f13ca5fc88127301cc1b626417010f91c)), refs [#288](https://github.com/mikomiel/privilege-broker/issues/288)
* send notifications to ntfy ([#308](https://github.com/mikomiel/privilege-broker/issues/308)) ([c4afc64](https://github.com/mikomiel/privilege-broker/commit/c4afc64a46a7d31c0a6847bf5c4968e8dfc786e5)), refs [#295](https://github.com/mikomiel/privilege-broker/issues/295)


### Bug Fixes

* check the broker settings before the database opens ([#302](https://github.com/mikomiel/privilege-broker/issues/302)) ([a9e2c2b](https://github.com/mikomiel/privilege-broker/commit/a9e2c2bcbcc6ab89e7e52908f451b10f6f4363eb)), refs [#288](https://github.com/mikomiel/privilege-broker/issues/288)
* check the key ID before the worker makes a path from it ([#309](https://github.com/mikomiel/privilege-broker/issues/309)) ([f910058](https://github.com/mikomiel/privilege-broker/commit/f910058910d00f1c96f53c148ba94de4dc1ed1f7))
* finish the operation in progress when the worker stops ([#300](https://github.com/mikomiel/privilege-broker/issues/300)) ([284be2d](https://github.com/mikomiel/privilege-broker/commit/284be2dba42f67ef593201f66f12839632d9b504)), refs [#292](https://github.com/mikomiel/privilege-broker/issues/292)
* keep the MCP server alive after a panic in a tool ([#306](https://github.com/mikomiel/privilege-broker/issues/306)) ([d9dd0ac](https://github.com/mikomiel/privilege-broker/commit/d9dd0ac3b8fd7f82d870b1407ad39ea4e8b4b86c)), refs [#291](https://github.com/mikomiel/privilege-broker/issues/291)
* make a failed passkey ceremony less likely and explain it ([68df694](https://github.com/mikomiel/privilege-broker/commit/68df69413989e081b91a0bedc546930f5c062ac6)), refs [#287](https://github.com/mikomiel/privilege-broker/issues/287)
* make a failed passkey ceremony less likely and explain it ([#297](https://github.com/mikomiel/privilege-broker/issues/297)) ([68df694](https://github.com/mikomiel/privilege-broker/commit/68df69413989e081b91a0bedc546930f5c062ac6))
* refuse a worker target without a host ([#317](https://github.com/mikomiel/privilege-broker/issues/317)) ([bce07c0](https://github.com/mikomiel/privilege-broker/commit/bce07c0ae09050c7786bee69c590d8efe32373db)), refs [#289](https://github.com/mikomiel/privilege-broker/issues/289)
* refuse webhook redirects and repeated trust headers ([#303](https://github.com/mikomiel/privilege-broker/issues/303)) ([9c5483d](https://github.com/mikomiel/privilege-broker/commit/9c5483d500534d57ed9193e7b6a5a1cd3feeb79a)), refs [#290](https://github.com/mikomiel/privilege-broker/issues/290)
* try the next node when a node is offline ([#304](https://github.com/mikomiel/privilege-broker/issues/304)) ([d154e1a](https://github.com/mikomiel/privilege-broker/commit/d154e1ab24c1d976375db843b1f537d670c1bbce)), refs [#292](https://github.com/mikomiel/privilege-broker/issues/292)


### Performance

* build console items outside the database lock ([#301](https://github.com/mikomiel/privilege-broker/issues/301)) ([3a5bd91](https://github.com/mikomiel/privilege-broker/commit/3a5bd9102478bfc01893e6e1bd392a77c175253f))

## [0.10.0](https://github.com/mikomiel/privilege-broker/compare/v0.9.0...v0.10.0) (2026-12-25)


### ⚠ BREAKING CHANGES

* the service does not start when PVE_BROKER_NOTIFY_WEBHOOK_FILE is set and the file is missing, unreadable or empty. Before the upgrade, repair the file or remove the setting.

### ci

* run the updater trial on a GitHub-hosted runner ([#268](https://github.com/mikomiel/privilege-broker/issues/268)) ([8c19a7f](https://github.com/mikomiel/privilege-broker/commit/8c19a7f986fc06591c71784e2a8838635bbd7fb4))


### Features

* add a command that checks for an approved release ([#228](https://github.com/mikomiel/privilege-broker/issues/228)) ([a16d4f3](https://github.com/mikomiel/privilege-broker/commit/a16d4f31c4022320d63963c224c88acdad68eb93)), refs [#142](https://github.com/mikomiel/privilege-broker/issues/142)
* add a command that compares the exported audit files with the database ([#242](https://github.com/mikomiel/privilege-broker/issues/242)) ([738c873](https://github.com/mikomiel/privilege-broker/commit/738c87338e1f51e7618720482afafd5767edb1e3)), refs [#156](https://github.com/mikomiel/privilege-broker/issues/156)
* add a host command that lists admins, passkeys and sessions ([#244](https://github.com/mikomiel/privilege-broker/issues/244)) ([98bba1c](https://github.com/mikomiel/privilege-broker/commit/98bba1c90bc9bc0cc69523743f77a3153e49c09c)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* add a local demo with a real approval page ([1eddf78](https://github.com/mikomiel/privilege-broker/commit/1eddf781e6e9ec068e3f98e72ad81e1355cc9ee9))
* add a local demo with a real approval page ([#276](https://github.com/mikomiel/privilege-broker/issues/276)) ([1eddf78](https://github.com/mikomiel/privilege-broker/commit/1eddf781e6e9ec068e3f98e72ad81e1355cc9ee9))
* add an optional retention of PVE requests ([dadb710](https://github.com/mikomiel/privilege-broker/commit/dadb710a16d17c1294e9ce0af57a8f7a03864381)), refs [#156](https://github.com/mikomiel/privilege-broker/issues/156)
* add an optional retention of PVE requests ([#271](https://github.com/mikomiel/privilege-broker/issues/271)) ([dadb710](https://github.com/mikomiel/privilege-broker/commit/dadb710a16d17c1294e9ce0af57a8f7a03864381))
* add and revoke passkeys on the Security page ([89004da](https://github.com/mikomiel/privilege-broker/commit/89004da7c23c3235fa999a4920404d5476aeb70c)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* add and revoke passkeys on the Security page ([#258](https://github.com/mikomiel/privilege-broker/issues/258)) ([89004da](https://github.com/mikomiel/privilege-broker/commit/89004da7c23c3235fa999a4920404d5476aeb70c))
* add privilege-broker-state with in-progress and backup ([#247](https://github.com/mikomiel/privilege-broker/issues/247)) ([aa2c25d](https://github.com/mikomiel/privilege-broker/commit/aa2c25d7afb7e63ae986dc1ec4807747fb5a10bb)), refs [#142](https://github.com/mikomiel/privilege-broker/issues/142)
* add the page for a registration link ([#252](https://github.com/mikomiel/privilege-broker/issues/252)) ([9fbe2f0](https://github.com/mikomiel/privilege-broker/commit/9fbe2f0ce045b86b2d0d3b63dbed5249fc387824)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* add the Security page, off by default ([#256](https://github.com/mikomiel/privilege-broker/issues/256)) ([d9de424](https://github.com/mikomiel/privilege-broker/commit/d9de4242750c3e62528c48500f48c3f76aff9e03)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* **core:** let a file close the service for all calls ([#241](https://github.com/mikomiel/privilege-broker/issues/241)) ([0461dbd](https://github.com/mikomiel/privilege-broker/commit/0461dbd3dbb26b2d82b9a283c560fedcc943db92)), refs [#142](https://github.com/mikomiel/privilege-broker/issues/142)
* **core:** let an admin confirm an identity change with a passkey ([989d2d0](https://github.com/mikomiel/privilege-broker/commit/989d2d0a25e3183bc54ac19591d4afdd9d2f0c77)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* **core:** let an admin revoke passkeys, remove admins and end sessions ([#240](https://github.com/mikomiel/privilege-broker/issues/240)) ([e597fd3](https://github.com/mikomiel/privilege-broker/commit/e597fd31c846904df985a3795cd5c867b42836ff)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* delete old audit rows with a setting ([#248](https://github.com/mikomiel/privilege-broker/issues/248)) ([341bacf](https://github.com/mikomiel/privilege-broker/commit/341bacfbb742d1830f8a1eeff653f96068d49dcb)), refs [#156](https://github.com/mikomiel/privilege-broker/issues/156)
* enroll the first passkey as a candidate ([#250](https://github.com/mikomiel/privilege-broker/issues/250)) ([7aa04f3](https://github.com/mikomiel/privilege-broker/commit/7aa04f37133f6c5fa93e8969260bace62da615d1)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* invite, confirm and remove admins on the Security page ([78a3e80](https://github.com/mikomiel/privilege-broker/commit/78a3e807353c62bb74ac70213605001786e1e0d6)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* invite, confirm and remove admins on the Security page ([#259](https://github.com/mikomiel/privilege-broker/issues/259)) ([78a3e80](https://github.com/mikomiel/privilege-broker/commit/78a3e807353c62bb74ac70213605001786e1e0d6))
* offer quantum-resistant algorithms for a new passkey ([#246](https://github.com/mikomiel/privilege-broker/issues/246)) ([69a5fdc](https://github.com/mikomiel/privilege-broker/commit/69a5fdc278a807e5924596361ece6e87f6af9591)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* recover an admin with a command on the broker host ([#253](https://github.com/mikomiel/privilege-broker/issues/253)) ([f6b0ce4](https://github.com/mikomiel/privilege-broker/commit/f6b0ce4cfe853b1bd40aab131175948b8a77517c)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* revoke passkeys and end sessions on the broker host ([#245](https://github.com/mikomiel/privilege-broker/issues/245)) ([5141ce4](https://github.com/mikomiel/privilege-broker/commit/5141ce4395bf69d48cff130848893490220d8235)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* **security:** polish the passkey pages and add a browser trial ([0f2c4db](https://github.com/mikomiel/privilege-broker/commit/0f2c4dba190d79b00b31490dbebe9c29f99f4ed2)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* **security:** polish the passkey pages and add a browser trial ([#261](https://github.com/mikomiel/privilege-broker/issues/261)) ([0f2c4db](https://github.com/mikomiel/privilege-broker/commit/0f2c4dba190d79b00b31490dbebe9c29f99f4ed2))
* send a notice for each change of the admins ([#254](https://github.com/mikomiel/privilege-broker/issues/254)) ([1db5996](https://github.com/mikomiel/privilege-broker/commit/1db5996523afe0fba63fa0f89fcbaf4cbb200de9)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* **state:** add the ready command ([#251](https://github.com/mikomiel/privilege-broker/issues/251)) ([23fa054](https://github.com/mikomiel/privilege-broker/commit/23fa0542b79c6d5edd9776f2197f7138b368c771)), refs [#142](https://github.com/mikomiel/privilege-broker/issues/142)
* store a new passkey as a candidate without authority ([#249](https://github.com/mikomiel/privilege-broker/issues/249)) ([0dc6806](https://github.com/mikomiel/privilege-broker/commit/0dc680665fce8c91d99069d9916209304bb07144)), refs [#95](https://github.com/mikomiel/privilege-broker/issues/95)
* store the expiry of requests and alert on an unused approval ([5e48a26](https://github.com/mikomiel/privilege-broker/commit/5e48a26dad1ec6f3b9cc149ec5a5c8047d9df4a6)), refs [#156](https://github.com/mikomiel/privilege-broker/issues/156)
* store the expiry of requests and alert on an unused approval ([#262](https://github.com/mikomiel/privilege-broker/issues/262)) ([5e48a26](https://github.com/mikomiel/privilege-broker/commit/5e48a26dad1ec6f3b9cc149ec5a5c8047d9df4a6))
* store unknown PVE outcomes and let an operator check them ([4569299](https://github.com/mikomiel/privilege-broker/commit/456929900d913690731c7031c5fed566d516ed0f)), refs [#156](https://github.com/mikomiel/privilege-broker/issues/156)
* store unknown PVE outcomes and let an operator check them ([#269](https://github.com/mikomiel/privilege-broker/issues/269)) ([4569299](https://github.com/mikomiel/privilege-broker/commit/456929900d913690731c7031c5fed566d516ed0f))
* store unknown UniFi outcomes and let an operator check them ([acceb09](https://github.com/mikomiel/privilege-broker/commit/acceb0962b9107bc2345f29682d3ad49890144bd)), refs [#156](https://github.com/mikomiel/privilege-broker/issues/156)
* store unknown UniFi outcomes and let an operator check them ([#266](https://github.com/mikomiel/privilege-broker/issues/266)) ([acceb09](https://github.com/mikomiel/privilege-broker/commit/acceb0962b9107bc2345f29682d3ad49890144bd))
* **updater:** add the host trial and the manual recovery guide ([9220db9](https://github.com/mikomiel/privilege-broker/commit/9220db939ef1b3e8778f4fed685445384a032f7c)), refs [#142](https://github.com/mikomiel/privilege-broker/issues/142)
* **updater:** add the host trial and the manual recovery guide ([#272](https://github.com/mikomiel/privilege-broker/issues/272)) ([9220db9](https://github.com/mikomiel/privilege-broker/commit/9220db939ef1b3e8778f4fed685445384a032f7c))
* **updater:** add the sample units and the installation guide ([3cb800e](https://github.com/mikomiel/privilege-broker/commit/3cb800e90369d9fab38b1cf01dc295bc63c71bdc)), refs [#142](https://github.com/mikomiel/privilege-broker/issues/142)
* **updater:** add the sample units and the installation guide ([#267](https://github.com/mikomiel/privilege-broker/issues/267)) ([3cb800e](https://github.com/mikomiel/privilege-broker/commit/3cb800e90369d9fab38b1cf01dc295bc63c71bdc))
* **updater:** add the steps until the backup and the way back ([ca86c9e](https://github.com/mikomiel/privilege-broker/commit/ca86c9ed3816734d9c8027882c2ca4a160e3e612)), refs [#142](https://github.com/mikomiel/privilege-broker/issues/142)
* **updater:** add the steps until the backup and the way back ([#260](https://github.com/mikomiel/privilege-broker/issues/260)) ([ca86c9e](https://github.com/mikomiel/privilege-broker/commit/ca86c9ed3816734d9c8027882c2ca4a160e3e612))
* **updater:** add the trial, the return and the command apply ([40dbb91](https://github.com/mikomiel/privilege-broker/commit/40dbb91ae0e5ca37859abaae5c3c646be78d8fc5)), refs [#142](https://github.com/mikomiel/privilege-broker/issues/142)
* **updater:** add the trial, the return and the command apply ([#264](https://github.com/mikomiel/privilege-broker/issues/264)) ([40dbb91](https://github.com/mikomiel/privilege-broker/commit/40dbb91ae0e5ca37859abaae5c3c646be78d8fc5))
* **updater:** end the trial at once when the new version is open ([ec16a55](https://github.com/mikomiel/privilege-broker/commit/ec16a5510c4baaf8c10998fbe7b799ca610e356e)), refs [#142](https://github.com/mikomiel/privilege-broker/issues/142)
* **updater:** end the trial at once when the new version is open ([#270](https://github.com/mikomiel/privilege-broker/issues/270)) ([ec16a55](https://github.com/mikomiel/privilege-broker/commit/ec16a5510c4baaf8c10998fbe7b799ca610e356e))
* **updater:** keep the state and the backup of an update safely ([#255](https://github.com/mikomiel/privilege-broker/issues/255)) ([2e086db](https://github.com/mikomiel/privilege-broker/commit/2e086db2c9c41b522524ccf1021fa2e6159daeb7)), refs [#142](https://github.com/mikomiel/privilege-broker/issues/142)

## [0.9.0](https://github.com/mikomiel/privilege-broker/compare/v0.8.0...v0.9.0) (2026-12-25)


### ⚠ BREAKING CHANGES

* **core:** the service does not start when PVE_BROKER_NOTIFY_WEBHOOK_FILE is set and the file is missing, unreadable or empty. Before the upgrade, repair the file or remove the setting.
* **core:** the service does not start when PVE_BROKER_NOTIFY_WEBHOOK_FILE is set and the file is missing, unreadable or empty. Before the upgrade, repair the file or remove the setting.

### Features

* add a command that exports the audit log to files ([#227](https://github.com/mikomiel/privilege-broker/issues/227)) ([2ec240e](https://github.com/mikomiel/privilege-broker/commit/2ec240e84e97ce4d8b89d0884222ab2c6433220e)), refs [#156](https://github.com/mikomiel/privilege-broker/issues/156)
* **core:** add the admins and passkey records to the database ([#223](https://github.com/mikomiel/privilege-broker/issues/223)) ([24f8e9d](https://github.com/mikomiel/privilege-broker/commit/24f8e9d3f1bc9fd9cf16bd5c1f544f9259133d74)), refs [#185](https://github.com/mikomiel/privilege-broker/issues/185)
* **core:** bind each sign-in and approval to an active admin and passkey ([#226](https://github.com/mikomiel/privilege-broker/issues/226)) ([7cc2209](https://github.com/mikomiel/privilege-broker/commit/7cc22098afefe537e17febb05905af53d27fcf0b))
* run the retention of UniFi requests in a maintenance task ([#222](https://github.com/mikomiel/privilege-broker/issues/222)) ([e0adf28](https://github.com/mikomiel/privilege-broker/commit/e0adf28f8ea377fcc0a1b3f568c64477cd8de81a)), refs [#156](https://github.com/mikomiel/privilege-broker/issues/156)


### Bug Fixes

* **passkeys:** refuse CBOR tags in authenticator data ([#233](https://github.com/mikomiel/privilege-broker/issues/233)) ([899f059](https://github.com/mikomiel/privilege-broker/commit/899f059eb0bea1c748462954f9ccfe00e98180de))

## [0.8.0](https://github.com/mikomiel/privilege-broker/compare/v0.7.0...v0.8.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* the service does not start when PVE_BROKER_NOTIFY_WEBHOOK_FILE is set and the file is missing, unreadable or empty. Before the upgrade, repair the file or remove the setting.
* **pve:** after the certificate is fetched, `execution_state` of a PVE request is `awaiting_report` and no longer `not_executed`. With a report of the worker it is `succeeded`, `failed`, `refused` or `uncertain`. A client that accepts only the earlier values needs the new ones. See [the upgrade page](https://github.com/mikomiel/privilege-broker/blob/v0.8.0/docs/upgrading.md) for the order of the upgrade and all changes that need an action.
* **packaging:** a direct installation of the approval service needs the server extra. Install the wheel file with [server] after its name, as docs/configuration.md shows.
* PVE approval and the end of a passkey enrollment need the configured `Origin` header. Browsers send it. A proxy that removes it stops approvals and enrollments.
* a caller with a configured mTLS identity gets HTTP 403 on the PVE approval page and its routes, `/status` included. Agents read `GET /v1/broker/requests/{request_id}`.
* the body of an HTTP 422 reply has text in `detail` and a list in `fields`. It was a list in `detail`. A body above 256 KiB gets HTTP 413.

### Features

* add GET /metrics with durable event totals ([#203](https://github.com/mikomiel/privilege-broker/issues/203)) ([827e27a](https://github.com/mikomiel/privilege-broker/commit/827e27acfec0198edc2282e3af3ec412fba09140))
* add GET /ready behind a monitoring token ([#197](https://github.com/mikomiel/privilege-broker/issues/197)) ([fc0f52b](https://github.com/mikomiel/privilege-broker/commit/fc0f52b6983c7636e1dc0a7676b35c258b8f44de)), refs [#156](https://github.com/mikomiel/privilege-broker/issues/156)
* count HTTP replies in the metrics ([#204](https://github.com/mikomiel/privilege-broker/issues/204)) ([0542ff6](https://github.com/mikomiel/privilege-broker/commit/0542ff6f29a3778473e85881ea676b351785c09e))
* give the shared refusals a stable code ([#190](https://github.com/mikomiel/privilege-broker/issues/190)) ([34c5b4e](https://github.com/mikomiel/privilege-broker/commit/34c5b4ed1740bc09d3586c21121cbee29c6aa939)), refs [#155](https://github.com/mikomiel/privilege-broker/issues/155)
* give the UniFi browser routes the limits of the PVE routes ([#178](https://github.com/mikomiel/privilege-broker/issues/178)) ([3f14f81](https://github.com/mikomiel/privilege-broker/commit/3f14f817f0aeca81a495227ff57ddb6d559b8f67)), refs [#167](https://github.com/mikomiel/privilege-broker/issues/167)
* limit request bodies and use one format for invalid requests ([#165](https://github.com/mikomiel/privilege-broker/issues/165)) ([4768629](https://github.com/mikomiel/privilege-broker/commit/4768629acefac4576f9a3e26c340642f11f986f5)), refs [#139](https://github.com/mikomiel/privilege-broker/issues/139)
* **mcp:** add the bridge frames and visible text in Go ([#184](https://github.com/mikomiel/privilege-broker/issues/184)) ([e868ffc](https://github.com/mikomiel/privilege-broker/commit/e868ffcff5c869aff472ea8df190a68e96dd5110)), refs [#102](https://github.com/mikomiel/privilege-broker/issues/102)
* **mcp:** add the Go MCP server ([#188](https://github.com/mikomiel/privilege-broker/issues/188)) ([9b64a94](https://github.com/mikomiel/privilege-broker/commit/9b64a94833fb00f2467c5d7937895d7dc5b333a7)), refs [#102](https://github.com/mikomiel/privilege-broker/issues/102)
* number the schema steps of the broker database ([#170](https://github.com/mikomiel/privilege-broker/issues/170)) ([47744a9](https://github.com/mikomiel/privilege-broker/commit/47744a98c4bbe29afcfeecf7ee96d62539fe865e))
* **packaging:** move the approval service dependencies to a server extra ([#160](https://github.com/mikomiel/privilege-broker/issues/160)) ([9e6d2a0](https://github.com/mikomiel/privilege-broker/commit/9e6d2a0390ea7963c2a674e6298a4851fe91d6c7)), refs [#101](https://github.com/mikomiel/privilege-broker/issues/101)
* **pve:** accept the result that a worker reports ([#208](https://github.com/mikomiel/privilege-broker/issues/208)) ([7f8ef43](https://github.com/mikomiel/privilege-broker/commit/7f8ef43b3fc536da7e303d4a6b6fc247b6a86899)), refs [#155](https://github.com/mikomiel/privilege-broker/issues/155)
* **pve:** add a worker command and end unreadable inputs ([#100](https://github.com/mikomiel/privilege-broker/issues/100)) ([c2ec1c5](https://github.com/mikomiel/privilege-broker/commit/c2ec1c50940312b3f4c184d5e13da88b5c23a3f7)), refs [#91](https://github.com/mikomiel/privilege-broker/issues/91)
* **pve:** add the privilege-broker-bridge command ([#161](https://github.com/mikomiel/privilege-broker/issues/161)) ([1e90a37](https://github.com/mikomiel/privilege-broker/commit/1e90a37403990bf775b1da66c5fb00b2f6d82c90)), refs [#102](https://github.com/mikomiel/privilege-broker/issues/102)
* **pve:** compare the key of a new request in the bridge ([#183](https://github.com/mikomiel/privilege-broker/issues/183)) ([c812601](https://github.com/mikomiel/privilege-broker/commit/c812601b5116a1678a565d3bf434037c2255cd7e)), refs [#155](https://github.com/mikomiel/privilege-broker/issues/155)
* **pve:** give each PVE and enrollment refusal a code ([#191](https://github.com/mikomiel/privilege-broker/issues/191)) ([593f9ab](https://github.com/mikomiel/privilege-broker/commit/593f9ab637081555255344129f44d82e14a8ed3a)), refs [#155](https://github.com/mikomiel/privilege-broker/issues/155)
* **pve:** give the broker client the code of a refusal ([#201](https://github.com/mikomiel/privilege-broker/issues/201)) ([77a0dcd](https://github.com/mikomiel/privilege-broker/commit/77a0dcdf04d7481358e711540c39330088b5bf05)), refs [#155](https://github.com/mikomiel/privilege-broker/issues/155)
* **pve:** let a client repeat a create call with one key ([#205](https://github.com/mikomiel/privilege-broker/issues/205)) ([8185a94](https://github.com/mikomiel/privilege-broker/commit/8185a94dafe7d44f5e02c4afa75962304a02d183))
* **pve:** let the bridge repeat a lost create call once ([#209](https://github.com/mikomiel/privilege-broker/issues/209)) ([d3eec81](https://github.com/mikomiel/privilege-broker/commit/d3eec816070841d52587b8dd0dd06adcddeeb66b)), refs [#155](https://github.com/mikomiel/privilege-broker/issues/155)
* **pve:** let the worker send its reports to the broker ([#214](https://github.com/mikomiel/privilege-broker/issues/214)) ([3edf9ca](https://github.com/mikomiel/privilege-broker/commit/3edf9ca8400d23acf618929cfd98c6a61d622c2f)), refs [#155](https://github.com/mikomiel/privilege-broker/issues/155)
* **pve:** make a report for the broker from each worker result ([#213](https://github.com/mikomiel/privilege-broker/issues/213)) ([bb6680a](https://github.com/mikomiel/privilege-broker/commit/bb6680a35085483f03c58f509d2759233e2a6177)), refs [#155](https://github.com/mikomiel/privilege-broker/issues/155)
* refuse agent identities on the PVE browser routes ([#174](https://github.com/mikomiel/privilege-broker/issues/174)) ([d47b881](https://github.com/mikomiel/privilege-broker/commit/d47b881608a89b887705d13be729e75afdec4d10)), refs [#140](https://github.com/mikomiel/privilege-broker/issues/140)
* tell an agent the approval link, the deadline and when to ask again ([#202](https://github.com/mikomiel/privilege-broker/issues/202)) ([b59d33e](https://github.com/mikomiel/privilege-broker/commit/b59d33e750d54dd79deb9f3a4e6222a9220fe975)), refs [#155](https://github.com/mikomiel/privilege-broker/issues/155)
* **ui:** decode the remaining documented firewall rule filters ([#163](https://github.com/mikomiel/privilege-broker/issues/163)) ([2b45b3b](https://github.com/mikomiel/privilege-broker/commit/2b45b3bb99a5c609041770ec847cf79e4ef0f40a))
* **ui:** show special characters and label requester text as claimed ([#128](https://github.com/mikomiel/privilege-broker/issues/128)) ([b0324d6](https://github.com/mikomiel/privilege-broker/commit/b0324d6d536ebade96ff0fd98922503e79a81228))
* **ui:** show the pickup state of an approved request ([#153](https://github.com/mikomiel/privilege-broker/issues/153)) ([5d55cb6](https://github.com/mikomiel/privilege-broker/commit/5d55cb6a6b6518fb8ec60adcda7f83d5fed1c0b3))
* **ui:** show the result that a PVE worker reports ([#210](https://github.com/mikomiel/privilege-broker/issues/210)) ([dbd53ba](https://github.com/mikomiel/privilege-broker/commit/dbd53ba60760cfef1cbb87de76500dd04a1548cd))
* **unifi:** give each UniFi and operator refusal a code ([#194](https://github.com/mikomiel/privilege-broker/issues/194)) ([eb49a27](https://github.com/mikomiel/privilege-broker/commit/eb49a278972837d8900204b312f57497b2bd40e7)), refs [#155](https://github.com/mikomiel/privilege-broker/issues/155)
* **unifi:** let a client repeat a create call with one key ([#207](https://github.com/mikomiel/privilege-broker/issues/207)) ([d9830aa](https://github.com/mikomiel/privilege-broker/commit/d9830aaad2f13eed8b33724ff1e8377ce54f6ed7))
* use one passkey ceremony for PVE approvals ([#175](https://github.com/mikomiel/privilege-broker/issues/175)) ([c2fb8fa](https://github.com/mikomiel/privilege-broker/commit/c2fb8fa0b8bc1e0a2526e8a2a06ba4db874788b3)), refs [#119](https://github.com/mikomiel/privilege-broker/issues/119)
* use the passkey ceremony for UniFi approvals and the sign-in ([#176](https://github.com/mikomiel/privilege-broker/issues/176)) ([c050789](https://github.com/mikomiel/privilege-broker/commit/c0507897186b2f3a0c2e61cb4f369f256733294b))


### Bug Fixes

* count a request that is not valid against the limit of its route ([#177](https://github.com/mikomiel/privilege-broker/issues/177)) ([2082fdc](https://github.com/mikomiel/privilege-broker/commit/2082fdc2bb0afc50c53c1a098d69df637746c37d)), refs [#171](https://github.com/mikomiel/privilege-broker/issues/171)
* **pve:** give a fixed text for an internal error and log the reason ([#198](https://github.com/mikomiel/privilege-broker/issues/198)) ([85da45d](https://github.com/mikomiel/privilege-broker/commit/85da45d3deea3025a31e5f0012bdd1c0c284f490))
* **pve:** keep one bad file or unclear reply from affecting other work ([#216](https://github.com/mikomiel/privilege-broker/issues/216)) ([e41c1ce](https://github.com/mikomiel/privilege-broker/commit/e41c1ce8e9002078b1bc9995beba307a60e044d5)), refs [#155](https://github.com/mikomiel/privilege-broker/issues/155)
* **pve:** name a state subdirectory that the worker cannot use ([#169](https://github.com/mikomiel/privilege-broker/issues/169)) ([b052bc6](https://github.com/mikomiel/privilege-broker/commit/b052bc6ccb3f9ebaa92a7ea43124fbabecb934ca)), refs [#168](https://github.com/mikomiel/privilege-broker/issues/168)
* **pve:** refuse a device as dispatcher input ([#154](https://github.com/mikomiel/privilege-broker/issues/154)) ([456ed97](https://github.com/mikomiel/privilege-broker/commit/456ed97bfebb207c300403d2e1dc938403c17f1b)), refs [#48](https://github.com/mikomiel/privilege-broker/issues/48)
* **pve:** refuse unusable worker settings at start ([#152](https://github.com/mikomiel/privilege-broker/issues/152)) ([4e2ee67](https://github.com/mikomiel/privilege-broker/commit/4e2ee67f3a04f7ee9af5fe98f6151338749dbd80)), refs [#148](https://github.com/mikomiel/privilege-broker/issues/148)
* **pve:** report a command that cannot be stopped as unknown ([#196](https://github.com/mikomiel/privilege-broker/issues/196)) ([6231474](https://github.com/mikomiel/privilege-broker/commit/6231474a0f5a5c82b7ffda99960b669c404ccddb))
* **pve:** say that signing is not configured and synchronise the race tests ([#150](https://github.com/mikomiel/privilege-broker/issues/150)) ([7e1f722](https://github.com/mikomiel/privilege-broker/commit/7e1f7221101024cddd57d5001ddc26e61e3d3d78))
* show the log lines of the service in the container ([#212](https://github.com/mikomiel/privilege-broker/issues/212)) ([5f2431b](https://github.com/mikomiel/privilege-broker/commit/5f2431b74fd0f00388fcef022fc342e0e08e8654)), refs [#185](https://github.com/mikomiel/privilege-broker/issues/185)
* stop the start when the configured webhook file cannot be used ([#215](https://github.com/mikomiel/privilege-broker/issues/215)) ([218213e](https://github.com/mikomiel/privilege-broker/commit/218213e0e4248d18c4c757eb15c699a68116db12)), refs [#185](https://github.com/mikomiel/privilege-broker/issues/185)
* **ui:** count repeated list entries and show exact texts ([#151](https://github.com/mikomiel/privilege-broker/issues/151)) ([5a08ec2](https://github.com/mikomiel/privilege-broker/commit/5a08ec299a9ebd2e3ff834ca6af942f91edf7b3f))
* **ui:** ignore the order of regions, applications and domains in a rule diff ([#173](https://github.com/mikomiel/privilege-broker/issues/173)) ([a3bc55e](https://github.com/mikomiel/privilege-broker/commit/a3bc55e2f363c7c9e4d4489346494f656f340f9e)), refs [#172](https://github.com/mikomiel/privilege-broker/issues/172)
* **ui:** send strict browser security headers on every HTML page ([#146](https://github.com/mikomiel/privilege-broker/issues/146)) ([fb4393b](https://github.com/mikomiel/privilege-broker/commit/fb4393bd1b2fb35491e86561dd73c896608c1879)), refs [#117](https://github.com/mikomiel/privilege-broker/issues/117)
* **ui:** show a worker report that arrives while the approval page is open ([#217](https://github.com/mikomiel/privilege-broker/issues/217)) ([0040fba](https://github.com/mikomiel/privilege-broker/commit/0040fbaa38bfd26a6cd08faee39608226e71a324)), refs [#211](https://github.com/mikomiel/privilege-broker/issues/211)

## [0.7.0](https://github.com/mikomiel/privilege-broker/compare/v0.6.2...v0.7.0) (2026-12-23)


### Features

* **pve:** add a dispatcher command and node install files ([#116](https://github.com/mikomiel/privilege-broker/issues/116)) ([58f1d26](https://github.com/mikomiel/privilege-broker/commit/58f1d26779d182758f0417930f3694ae71a5187a)), refs [#101](https://github.com/mikomiel/privilege-broker/issues/101)


### Bug Fixes

* count request limits per caller and cap pending requests at 10 for each identity and provider ([d662324](https://github.com/mikomiel/privilege-broker/commit/d6623247da077d96e8769d8b3d1350d8ecf8dc44)), refs [#114](https://github.com/mikomiel/privilege-broker/issues/114)
* **deps:** update the passkey, cryptography and web server libraries ([fa16e20](https://github.com/mikomiel/privilege-broker/commit/fa16e20856ee0fc9e5f71ae8d23a3e78f56aa732))
* give the executor its own deadline after approval; a UniFi approval must now be claimed within 90 seconds ([a86efc5](https://github.com/mikomiel/privilege-broker/commit/a86efc5fde436d601348d5b330d61ef842bb3f97))
* **pve:** decide every request transition in its write transaction ([#137](https://github.com/mikomiel/privilege-broker/issues/137)) ([d26a3fe](https://github.com/mikomiel/privilege-broker/commit/d26a3fe5a45b815c0ffffc1ff7acd97c343b4b76)), refs [#118](https://github.com/mikomiel/privilege-broker/issues/118)
* use one request count for each agent route ([#136](https://github.com/mikomiel/privilege-broker/issues/136)) ([f3d6013](https://github.com/mikomiel/privilege-broker/commit/f3d6013a5b88d8b630b7e3518882b14221f5b886)), refs [#135](https://github.com/mikomiel/privilege-broker/issues/135)

## [0.6.2](https://github.com/mikomiel/privilege-broker/compare/v0.6.1...v0.6.2) (2026-12-23)


### Bug Fixes

* **pve:** pin the passkey algorithms used at enrollment ([#112](https://github.com/mikomiel/privilege-broker/issues/112)) ([f8c562b](https://github.com/mikomiel/privilege-broker/commit/f8c562bd51e0a1af45a4c3535735a58c451079c0))
* **pve:** store and sign one normalized SSH public key ([#93](https://github.com/mikomiel/privilege-broker/issues/93)) ([4691f27](https://github.com/mikomiel/privilege-broker/commit/4691f27308174050d575e2abc105bf6317fe2989)), closes [#92](https://github.com/mikomiel/privilege-broker/issues/92)
* **ui:** decode documented rule values and order the policy notification ([#125](https://github.com/mikomiel/privilege-broker/issues/125)) ([1da5aec](https://github.com/mikomiel/privilege-broker/commit/1da5aec622464c07b4bce19310b6554c8f433456))
* **ui:** show complete traffic lists with the widest entries first ([#97](https://github.com/mikomiel/privilege-broker/issues/97)) ([f2864a6](https://github.com/mikomiel/privilege-broker/commit/f2864a69f6b8b31b4ab07daad5e700a0c8d5f03a)), closes [#90](https://github.com/mikomiel/privilege-broker/issues/90)
* **ui:** show every field of a firewall rule ([#123](https://github.com/mikomiel/privilege-broker/issues/123)) ([4e5c8df](https://github.com/mikomiel/privilege-broker/commit/4e5c8df7d064be73cab4d1ad4e6367786c6c3021)), closes [#98](https://github.com/mikomiel/privilege-broker/issues/98)

## [0.6.1](https://github.com/mikomiel/privilege-broker/compare/v0.6.0...v0.6.1) (2026-12-22)


### Bug Fixes

* **pve:** report an unanswered or interrupted dispatch as unknown ([#79](https://github.com/mikomiel/privilege-broker/issues/79)) ([6d2ffb8](https://github.com/mikomiel/privilege-broker/commit/6d2ffb868ccdb4f355846ac17567df565fc32855)), closes [#78](https://github.com/mikomiel/privilege-broker/issues/78)

## [0.6.0](https://github.com/mikomiel/privilege-broker/compare/v0.5.0...v0.6.0) (2026-12-22)


### Features

* publish the image through the shared release actions ([#81](https://github.com/mikomiel/privilege-broker/issues/81)) ([12e1e21](https://github.com/mikomiel/privilege-broker/commit/12e1e2168169f2d45edfd5509b6e19ae46e60c42))

## [0.5.0](https://github.com/mikomiel/privilege-broker/compare/v0.4.0...v0.5.0) (2026-12-19)


### Features

* **ui:** redesign approval pages and add passkey-gated history console ([#75](https://github.com/mikomiel/privilege-broker/issues/75)) ([71ed24d](https://github.com/mikomiel/privilege-broker/commit/71ed24d2e1dce38b7111071c712b6bbd3ea3349f))
* **unifi:** add bounded retention for terminal request history ([#72](https://github.com/mikomiel/privilege-broker/issues/72)) ([0b9e1de](https://github.com/mikomiel/privilege-broker/commit/0b9e1de87d66c51b15088bae4f4b314ed07f84e8))

## [0.4.0](https://github.com/mikomiel/privilege-broker/compare/v0.3.0...v0.4.0) (2026-12-13)


### Features

* **unifi:** add passkey approvals for reorder and traffic matching lists ([#70](https://github.com/mikomiel/privilege-broker/issues/70)) ([93567dc](https://github.com/mikomiel/privilege-broker/commit/93567dcfe065f4ca5dd402939d7cc69e0356cb59))


### Bug Fixes

* **unifi:** index proposal scope for bounded work-queue queries ([#68](https://github.com/mikomiel/privilege-broker/issues/68)) ([8d37315](https://github.com/mikomiel/privilege-broker/commit/8d37315c4b78c8437c3a16902d940d1e6c17d70b))

## [0.3.0](https://github.com/mikomiel/privilege-broker/compare/v0.2.1...v0.3.0) (2026-11-18)


### Features

* **unifi:** add passkey approvals for firewall operations ([#54](https://github.com/mikomiel/privilege-broker/issues/54)) ([d9a07a1](https://github.com/mikomiel/privilege-broker/commit/d9a07a1682213cd4fc50767f87762739f117c07b)), closes [#53](https://github.com/mikomiel/privilege-broker/issues/53)

## [0.2.1](https://github.com/mikomiel/privilege-broker/compare/v0.2.0...v0.2.1) (2026-11-17)


### Bug Fixes

* **dispatcher:** bound child output capture at the pipe ([fd6a613](https://github.com/mikomiel/privilege-broker/commit/fd6a6135fdeade91a0ae7e0c2dfc140809535a39))
* **dispatcher:** bound child output capture at the pipe ([d2a8e49](https://github.com/mikomiel/privilege-broker/commit/d2a8e4964859cb553875f50ce8b674e81f41c43c))
* **dispatcher:** keep strict decoding and handle capture faults ([de783d2](https://github.com/mikomiel/privilege-broker/commit/de783d2b1bb9ae8bc54bf387b405e87607d1ff56))

## [0.2.0](https://github.com/mikomiel/privilege-broker/compare/v0.1.0...v0.2.0) (2026-11-15)


### Features

* **pve:** add the typed dispatcher and durable claim store ([2fc7b5f](https://github.com/mikomiel/privilege-broker/commit/2fc7b5f4466dcd2b0871c3d8bbdecddd64bcdc70))
* **pve:** add the typed dispatcher and durable claim store ([bc9fc39](https://github.com/mikomiel/privilege-broker/commit/bc9fc39a52f82f6a7a430da8e388f2ec21d3626c))
* **pve:** dispatch policy-bounded snapshot pruning ([879cdeb](https://github.com/mikomiel/privilege-broker/commit/879cdeb5476474f60f57a89178b626985ea07ba6))
* **pve:** dispatch policy-bounded snapshot pruning ([af2a688](https://github.com/mikomiel/privilege-broker/commit/af2a688a6d199dd6bdef6ed5b6b5d96c0a6a4507))


### Bug Fixes

* **pve:** accept file stdin and normalise decoder recursion ([9ad73fe](https://github.com/mikomiel/privilege-broker/commit/9ad73fe7e950974d0a93f2ee9034cf686e7e6885))
* **pve:** bound prune replies, replay unknown reports and serialize migration ([3a03955](https://github.com/mikomiel/privilege-broker/commit/3a03955237e02379bc07c9f4ce891b902dacdaa9))
* **pve:** bound request intake and survive undecodable output ([4c417b5](https://github.com/mikomiel/privilege-broker/commit/4c417b57973081ae1b835df57c0a0f06b651ad18))
* **pve:** bound uncertain prune replies and drop stale status text ([50ee2cd](https://github.com/mikomiel/privilege-broker/commit/50ee2cdeace55837bf26d877ab3a2fb75f6c34c4))
* **pve:** carry dispatcher uncertainty into the worker result ([a353373](https://github.com/mikomiel/privilege-broker/commit/a353373e5d6f71a9f88e6c6680ee7ebec5f84078))
* **pve:** guard claim-store construction and prove claim retention ([dee44bc](https://github.com/mikomiel/privilege-broker/commit/dee44bc1357976f1e520efcf789a1146bede02ec))
* **pve:** guard prune failures and persist the structured report ([ed44fc1](https://github.com/mikomiel/privilege-broker/commit/ed44fc190059160a7e373437b7e3d0ae1888ddbd))
* **pve:** handle non-pipe stdin and interpreter-depth refusals ([b94233b](https://github.com/mikomiel/privilege-broker/commit/b94233bbf76506742e98410189bb5b9f27b44cf7))
* **pve:** keep DST-ambiguous snapshots inside retention ([c5bf986](https://github.com/mikomiel/privilege-broker/commit/c5bf98659401f61c656794aaeac02fbcb0a3107c))
* **pve:** keep the bounded prune report in the worker result ([b2007fe](https://github.com/mikomiel/privilege-broker/commit/b2007fe8e7c5119463e307430c8fdf599ca29bf4))
* **pve:** make claims crash-durable and scope dispatch exclusivity ([b1cef6a](https://github.com/mikomiel/privilege-broker/commit/b1cef6a92a9339b968bd66a8f7def302bce220eb))
* **pve:** retry the claim schema bootstrap against a short lock ([d341b88](https://github.com/mikomiel/privilege-broker/commit/d341b888e7946e2f25c835ecf7ae4bbacb73157f))
* **pve:** retry the claim schema bootstrap within one budget ([7128617](https://github.com/mikomiel/privilege-broker/commit/7128617e359d54810bdd6f57469bf6db12b2b7e5)), closes [#37](https://github.com/mikomiel/privilege-broker/issues/37)
* **pve:** scope dispatch to one host and report persistence faults ([79c37b1](https://github.com/mikomiel/privilege-broker/commit/79c37b17eb700fbed6ea8af9ec853c1e2e5ec324))
* **release:** let release-please tag and publish GitHub Releases ([7c985eb](https://github.com/mikomiel/privilege-broker/commit/7c985ebfb3279687fbd307ea018093561f8d4f23))
* **release:** let release-please tag and publish GitHub Releases ([ca3cacb](https://github.com/mikomiel/privilege-broker/commit/ca3cacb68da3aa11d77191046bcfd77b876458ea))

## 0.1.0 (2026-11-14)


### Features

* **pve:** add agent-facing approval/execution status contract ([3313f3d](https://github.com/mikomiel/privilege-broker/commit/3313f3de593a9427568b38b7a624a18f94468c03))
* **pve:** add agent-facing approval/execution status contract ([ccd5b20](https://github.com/mikomiel/privilege-broker/commit/ccd5b20b9b82c98e966f244322bf11b295921c2d))
* **pve:** extract agent bridge, client and execution worker ([28f5cb4](https://github.com/mikomiel/privilege-broker/commit/28f5cb45f493681874900f0445ddadb0983ab37d))
* **pve:** extract agent bridge, client and execution worker ([1c9cd7a](https://github.com/mikomiel/privilege-broker/commit/1c9cd7a0302425a6a64d77a9938d6b6bf244e144))
* **pve:** extract authorization foundation and align GitHub tooling ([e76d605](https://github.com/mikomiel/privilege-broker/commit/e76d6054b1b6980697fb5b6cf8c9418074c2c08b))
* **pve:** extract authorization foundation and GitHub baseline ([db31577](https://github.com/mikomiel/privilege-broker/commit/db3157720f2148a78fce6d1c0f45a168037b44f1))
* **pve:** extract WebAuthn approval service and notifications ([f6d85ca](https://github.com/mikomiel/privilege-broker/commit/f6d85ca00c35009dcd477518992f32d68a972288))
* **pve:** extract WebAuthn approval service and notifications ([9c91ae7](https://github.com/mikomiel/privilege-broker/commit/9c91ae7e3202000ddd1f6c97bc61e180718f11b0))


### Bug Fixes

* **pve:** bound worker capture and format safe errors ([73d43f4](https://github.com/mikomiel/privilege-broker/commit/73d43f412fb6e54d55a540f57fca5704e423f102))
* **pve:** bound worker capture and format safe errors ([5cc4922](https://github.com/mikomiel/privilege-broker/commit/5cc4922dfc280e7f367a7527f9a659a11369fc5a))
* **pve:** classify bounded response framing and decoder failures ([ac32699](https://github.com/mikomiel/privilege-broker/commit/ac326997771222401b4dc12c156f5752603cfeba))
* **pve:** close broker client and worker failure paths ([24e311a](https://github.com/mikomiel/privilege-broker/commit/24e311a5ac171f7acddbba9477a89f79bf10ce40))
* **pve:** enforce fresh deadlines across locked state transitions ([41e59e0](https://github.com/mikomiel/privilege-broker/commit/41e59e0b52f0796d0986b7af92260947f7d64cd7))
* **pve:** guard authority at the SQLite commit boundary ([9d28355](https://github.com/mikomiel/privilege-broker/commit/9d283558e3f26d7fce3f974c750c669c9198c767))
* **pve:** handle truncated replies and publish results atomically ([fde9db8](https://github.com/mikomiel/privilege-broker/commit/fde9db8e12cba0bf1996165931e539d6f8473b7b))
* **pve:** keep approval data outside executable script context ([533ee21](https://github.com/mikomiel/privilege-broker/commit/533ee2148205b69e7d833fce02f9aae92546f057))
* **pve:** revalidate certificate deadlines under the issuance lock ([672aeae](https://github.com/mikomiel/privilege-broker/commit/672aeaefc56d13d466db6619dad85119f25a4e99))

## Changelog

No product release has been published.

Release-please will propose version and changelog changes in a release PR.
See [the release process](docs/releases.md) for the separate publication gate.
