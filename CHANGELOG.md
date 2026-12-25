# Changelog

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
