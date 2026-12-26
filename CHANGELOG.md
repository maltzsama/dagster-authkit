# Changelog

All notable changes to dagster-authkit will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

<!-- version list -->

## [1.3.2](https://github.com/maltzsama/dagster-authkit/compare/v1.3.1...v1.3.2) (2026-12-26)


### Bug Fixes

* **deps:** patched dependency tree, tracked uv.lock, Python 3.10 dropped ([c6c51a2](https://github.com/maltzsama/dagster-authkit/commit/c6c51a205dfe77ad10444c64222503b15df3f493))
* **deps:** resolve the dependency tree onto patched releases and track uv.lock ([ca07ed7](https://github.com/maltzsama/dagster-authkit/commit/ca07ed75dcda9afc638bbcefb241eb422e315a42))
* **docs:** repair README links that break on the docs site ([e113e96](https://github.com/maltzsama/dagster-authkit/commit/e113e969c5b7cb402c57c4aea3618d58caadccdf))
* **proxy:** enforce trusted proxy IP check on WebSocket connections ([c0d2fa6](https://github.com/maltzsama/dagster-authkit/commit/c0d2fa639619c79b25dadb657b9ea73dc33a6211))
* **release:** make release-please update uv.lock (repairs [#67](https://github.com/maltzsama/dagster-authkit/issues/67)) ([4efbbad](https://github.com/maltzsama/dagster-authkit/commit/4efbbad0233edf24817285e0c4e0c674fc3be455))
* **release:** update uv.lock via a generic marker instead of the toml updater ([6f88dfa](https://github.com/maltzsama/dagster-authkit/commit/6f88dfaf5ede3f97752507f7c74cd05bb1f10045))
* **security:** reject GraphQL mutations sent in the URL ([1314467](https://github.com/maltzsama/dagster-authkit/commit/13144678af02f35833b4fd3d7c63e7763097d0a4))
* **security:** require the CSRF cookie on login ([e057ee2](https://github.com/maltzsama/dagster-authkit/commit/e057ee29a3a86c26aae5deab1b78965b7052a215))
* **security:** security fixes for 1.3.2 ([f0b4a10](https://github.com/maltzsama/dagster-authkit/commit/f0b4a10a118647496ad252c0a8f7d35082d5f20b))


### Documentation

* add a security policy ([8226f09](https://github.com/maltzsama/dagster-authkit/commit/8226f0988bf0917a9c879b080175b32f06a5f837))
* explain the bcrypt pre-hash and dismiss the two CodeQL alerts ([8a06030](https://github.com/maltzsama/dagster-authkit/commit/8a06030e3c729cf2579ab3adf835cf74d6bc3d33))
* explain the bcrypt pre-hash behind the CodeQL alert ([419c2b4](https://github.com/maltzsama/dagster-authkit/commit/419c2b4f83804d7c8f591cbf60ea194c8dfbfddb))
* fix the docs build broken by the security policy link ([68bfdba](https://github.com/maltzsama/dagster-authkit/commit/68bfdba80d7641cea15267a614c0300e0b416b0b))


### Continuous Integration

* enforce ruff formatting and run lint as its own job ([5a89f88](https://github.com/maltzsama/dagster-authkit/commit/5a89f8855fa3b1266cc7a985861a38fa302dfd3a))
* gate on ruff formatting, run lint as its own job, surface dep bumps in the changelog ([c7edb9d](https://github.com/maltzsama/dagster-authkit/commit/c7edb9daf145128a46dd860e94e1f9e557361a66))
* let mkdocstrings format signatures with ruff ([7f1875c](https://github.com/maltzsama/dagster-authkit/commit/7f1875ce2ddc539b15acca50757ba41627e83215))
* **release:** bump the version inside uv.lock in the release PR ([8ced092](https://github.com/maltzsama/dagster-authkit/commit/8ced092afbe8fe937e8a878bcd652a6839639d5b))
* **release:** keep the version inside uv.lock in sync with the release PR ([7f695af](https://github.com/maltzsama/dagster-authkit/commit/7f695af0501170da295f907f742087adff8e7c43))


### Miscellaneous

* add Dependabot and make `make lint` fail on ruff errors ([833bbc7](https://github.com/maltzsama/dagster-authkit/commit/833bbc7ebcda44cce6c95800e611e8e3b8470bae))
* **ci:** run skipped tests, cover Python 3.13 and 3.14, sign releases ([ca1a42e](https://github.com/maltzsama/dagster-authkit/commit/ca1a42e8205f0184484d22312914eafb00d82f39))
* **ci:** run the Active Directory tests on pull requests that change LDAP ([c9414bb](https://github.com/maltzsama/dagster-authkit/commit/c9414bbd0080b70ac5cf721d2b91898125f4aa67))
* **ci:** run the Redis and docs checks and test Python 3.13 and 3.14 ([aef5c44](https://github.com/maltzsama/dagster-authkit/commit/aef5c4471d09bacbaa2cb0c8e6c2e45e871dd4a0))
* **deps:** bump python dependencies and docutils ([bf46fb4](https://github.com/maltzsama/dagster-authkit/commit/bf46fb4a9ce25c07e07931160ea091d7b641744f))
* **deps:** bump python dependencies and docutils ([69d9e57](https://github.com/maltzsama/dagster-authkit/commit/69d9e57e48b73777a69f9381c25f06a2114c1eb7))
* **deps:** bump python from 3.11-slim to 3.13-slim ([e9350ab](https://github.com/maltzsama/dagster-authkit/commit/e9350abeebe2bb126398cc4a08cb73610b753177))
* **deps:** bump python from 3.11-slim to 3.13-slim ([15bb48a](https://github.com/maltzsama/dagster-authkit/commit/15bb48a9efcd4d8333ac11502e9ae56524bfe9f7))
* **deps:** bump the actions group with 13 updates ([912a093](https://github.com/maltzsama/dagster-authkit/commit/912a093992d72974389f2e8be9863e4e94e7063e))
* **deps:** bump the actions group with 13 updates ([a7d1402](https://github.com/maltzsama/dagster-authkit/commit/a7d1402fe819b414d62ba528c63508c7dab0026a))
* **deps:** drop Python 3.10, which is end-of-life ([6902b4c](https://github.com/maltzsama/dagster-authkit/commit/6902b4cf20908d620a38afe9f5941edeb50d3eaa))
* **release:** sign the Helm chart and the image with Cosign ([402d507](https://github.com/maltzsama/dagster-authkit/commit/402d50798f6f784ff4aab8ec17b2b73852a4415e))
* **release:** surface dependency and CI commits in the changelog ([6fede1a](https://github.com/maltzsama/dagster-authkit/commit/6fede1a07e44cf106de326bf36cb075ce9294121))

## [1.3.1](https://github.com/maltzsama/dagster-authkit/compare/v1.3.0...v1.3.1) (2026-12-13)


### Bug Fixes

* align the README with the code and apply the LDAP timeout ([ccf3b27](https://github.com/maltzsama/dagster-authkit/commit/ccf3b27ecca6ce24270b87aa1e2524b67a941f2a))
* **audit:** honor DAGSTER_AUTH_AUDIT_LOG=false ([84081b8](https://github.com/maltzsama/dagster-authkit/commit/84081b884c65ea5c7d6047a6f7de62ea3aad5b63))
* **audit:** honor DAGSTER_AUTH_AUDIT_LOG=false ([01645ca](https://github.com/maltzsama/dagster-authkit/commit/01645ca8e6c3f68a446174764a9129c09ab57857)), closes [#57](https://github.com/maltzsama/dagster-authkit/issues/57)
* bump the session version in the same UPDATE as the account change ([2ef2fc8](https://github.com/maltzsama/dagster-authkit/commit/2ef2fc8ab7865fb4fbff40a3c8ddab72efe242d8))
* bump the session version in the same UPDATE as the account change ([a68e271](https://github.com/maltzsama/dagster-authkit/commit/a68e271691c132f10e9f093f6ba2093a5f54d2b3))
* **docs:** address review comments on the proxy, OAuth and LDAP settings ([91ec4e4](https://github.com/maltzsama/dagster-authkit/commit/91ec4e457a5ec5c1dd3bde73a56da2126ddc9b15))
* **docs:** correct the manual installation and proxy setup instructions ([0097f20](https://github.com/maltzsama/dagster-authkit/commit/0097f20257e2e1ba872cd7670b686a745288f92a))
* **docs:** document the log settings and Redis session deletion ([0f1730e](https://github.com/maltzsama/dagster-authkit/commit/0f1730eeb5cb1f29bc086841d47e4ef82cb00513))
* **docs:** mention the trust-all alternative to the proxy IP list ([a790535](https://github.com/maltzsama/dagster-authkit/commit/a79053506006269c76a6531d221499be07ac2f57))
* **docs:** state how to turn audit events off ([1e94465](https://github.com/maltzsama/dagster-authkit/commit/1e9446579443803fef645f6ea9f62cfa6d56c7bc))
* **ldap:** apply DAGSTER_AUTH_LDAP_TIMEOUT ([aacbdaf](https://github.com/maltzsama/dagster-authkit/commit/aacbdaff5479821468e915541044b366c2933404))
* **ldap:** issue 48 - follow ups from PR [#37](https://github.com/maltzsama/dagster-authkit/issues/37) ([11df311](https://github.com/maltzsama/dagster-authkit/commit/11df31198bd27b208fbb487a7f4e19edd0eebde8))
* **ldap:** issue 48 - follow ups from PR [#37](https://github.com/maltzsama/dagster-authkit/issues/37) ([bb50910](https://github.com/maltzsama/dagster-authkit/commit/bb509102c239f0937eebd4524119cf15f06f9944))
* **ldap:** keep user DNs and group lists out of INFO logs ([48a01b0](https://github.com/maltzsama/dagster-authkit/commit/48a01b0f5327b1b7cb1f4ad58726bb522b883c3a))
* **ldap:** keep user DNs and group lists out of INFO logs ([1df4212](https://github.com/maltzsama/dagster-authkit/commit/1df42129020ecf611aa90b91a8a1aec891f9a4bc))
* **ldap:** skip search referrals when reading DNs ([cfa2cf2](https://github.com/maltzsama/dagster-authkit/commit/cfa2cf2b5132eb49a0320da3f00b83e4cbe2ef70))
* **ldap:** skip search referrals when reading DNs ([ccedb64](https://github.com/maltzsama/dagster-authkit/commit/ccedb6487acbaffed7637219782a45f80792df61))
* list_users transient failure handling ([b404f4b](https://github.com/maltzsama/dagster-authkit/commit/b404f4b87600e48020c8d5975f3ef31e2738c158))
* **proxy:** log per-request auth details (email, groups) only at DEBUG ([e2cb8ec](https://github.com/maltzsama/dagster-authkit/commit/e2cb8ecb8c6a89ff9d5f29a12f844e46bd3e2fe0))
* **proxy:** log per-request auth details (email, groups) only at DEBUG ([827e3df](https://github.com/maltzsama/dagster-authkit/commit/827e3dfe7f45d21aa052fbd59d028c08e4f2ff7a))


### Documentation

* describe the session version check for Redis sessions ([cfac6b3](https://github.com/maltzsama/dagster-authkit/commit/cfac6b3500c53f73bb063118197a5629b76e33fe))

## [1.3.0](https://github.com/maltzsama/dagster-authkit/compare/v1.2.0...v1.3.0) (2026-12-09)


### Features

* **ldap:** map Active Directory groups to roles ([3265872](https://github.com/maltzsama/dagster-authkit/commit/32658723cd5e6ced7d3c401ac3d4b8e365732ce0))
* **ldap:** map Active Directory groups to roles ([5cdd771](https://github.com/maltzsama/dagster-authkit/commit/5cdd771baf4821cf0a623b22ea5272d2dbe40905))
* **ldap:** TLS options for connecting through a proxy ([196d29a](https://github.com/maltzsama/dagster-authkit/commit/196d29a5d05aecd3f4045dbcb6450eaec0e82f55))
* **ldap:** TLS options for connecting through a proxy ([c573c2c](https://github.com/maltzsama/dagster-authkit/commit/c573c2cdbbcf1b2a9406626fd93f7567324d7374))
* **runs:** tag runs and backfills with the launching user ([4a1627d](https://github.com/maltzsama/dagster-authkit/commit/4a1627da5e2c8fc8da1aa8f8674e241ac051a26b))
* **runs:** tag runs and backfills with the launching user ([6556e99](https://github.com/maltzsama/dagster-authkit/commit/6556e9926982115afd28e39b8fb31d28b3c05d2c))


### Bug Fixes

* address maltzsama's review comments ([8cd53e0](https://github.com/maltzsama/dagster-authkit/commit/8cd53e03cccdf864de563904f6dda8ed40d54d95))
* **chart:** align values schema, drop dead dagster.yml, require proxy trustedIPs ([f2bab1e](https://github.com/maltzsama/dagster-authkit/commit/f2bab1ec4ed218c5a9d858bf8a20575ed4687595))
* **chart:** align values schema, drop dead dagster.yml, require proxy trustedIPs ([4ce140c](https://github.com/maltzsama/dagster-authkit/commit/4ce140c83fb255b8a1225ae81e0d51618f469667))
* count only the Redis sessions that were actually deleted ([918279f](https://github.com/maltzsama/dagster-authkit/commit/918279fc485b1bcd86a19af09ab96c522bb87824))
* keep the newest session version in the version cache ([b0dce79](https://github.com/maltzsama/dagster-authkit/commit/b0dce79eda286b5460bb0004eec045286d072cbf))
* **ldap:** don't let a service-connection bind failure escape _resolve_primary_group_dn ([6d9c7b1](https://github.com/maltzsama/dagster-authkit/commit/6d9c7b10afb1eb9a31b2e8d6e619062f7073d0ad))
* **ldap:** normalise interior escaped spaces like literal ones in _norm_dn ([d3d9b59](https://github.com/maltzsama/dagster-authkit/commit/d3d9b599a38d108ede04dcdaf30c9c5ddb75ab63))
* **ldap:** reject wildcard TLS_VALID_NAMES and qualify TLS 1.3 diagnosis ([54fc7db](https://github.com/maltzsama/dagster-authkit/commit/54fc7dbbf0327024e7640bf13976205bb4016459))
* **ldap:** resolve primary group with service conn; keep escaped DN separators distinct ([b11205e](https://github.com/maltzsama/dagster-authkit/commit/b11205efd08b71bd6208d16b135e21549a4fce02))
* **ldap:** skip searchResRef referral entries in list_users ([514cac4](https://github.com/maltzsama/dagster-authkit/commit/514cac4c6ed40ecf4c8043f230727424424e184f))
* **ldap:** treat ldap3 empty successful nested-group search as not a member ([a374005](https://github.com/maltzsama/dagster-authkit/commit/a3740053b82566ac32ed6dc571407eb84374cec0))
* lint ([49e78f2](https://github.com/maltzsama/dagster-authkit/commit/49e78f25ea233cf4fba7838bde611f544f35442e))
* lint ([56c3711](https://github.com/maltzsama/dagster-authkit/commit/56c3711f0146c2cbe07b44ca4067b62052e0b1d4))
* lower the cached version only from a read that started after it was cached ([b8b202e](https://github.com/maltzsama/dagster-authkit/commit/b8b202ee4a9f1ba981c7877c207625fe19dce21b))
* merge conflicts ([894ca42](https://github.com/maltzsama/dagster-authkit/commit/894ca42006476b42b6d5117a72b660daf5283245))
* merge duplicate request headers instead of keeping one ([efc617e](https://github.com/maltzsama/dagster-authkit/commit/efc617e856d5b78fce04624203e81b1042a90cc2))
* merge duplicate request headers instead of keeping one ([d49002b](https://github.com/maltzsama/dagster-authkit/commit/d49002b368900d1ee30dddc8733a966495f16aa9))
* more review comments ([ee17a04](https://github.com/maltzsama/dagster-authkit/commit/ee17a0470f4976e5b1cc7ea5eaa5f0aa91444f5d))
* never let a stale read lower the cached session version ([8114d2b](https://github.com/maltzsama/dagster-authkit/commit/8114d2b4b4162d88a0004b6ab8ba601b68a76c59))
* parse each repeated header line separately for group mapping ([4272cfc](https://github.com/maltzsama/dagster-authkit/commit/4272cfcd8e79915049a94cec968c455827b75b36))
* publish the resolved version getter only after it is set ([5b015f1](https://github.com/maltzsama/dagster-authkit/commit/5b015f18bd31194121d310107473ced8b9b57e4e))
* redact URL/DSN credentials in startup logs by default ([efbbfa9](https://github.com/maltzsama/dagster-authkit/commit/efbbfa9ff693895fd2838887d1e3690f54586595))
* redact URL/DSN credentials in startup logs by default ([afa2643](https://github.com/maltzsama/dagster-authkit/commit/afa2643afe89bdf805c6a7fec3ac5c78c9260f72))
* refuse to create a Redis session without a session version ([bcf7551](https://github.com/maltzsama/dagster-authkit/commit/bcf7551a33efeee63b29461cdae274b9b9c9f406))
* reject sessions of logins that race an account change ([00878b4](https://github.com/maltzsama/dagster-authkit/commit/00878b4498b0ab2944d4fa2b92f1e5244927c48e))
* reject sessions of logins that race an account change ([752d805](https://github.com/maltzsama/dagster-authkit/commit/752d805f17edcaf5a0f851b9a1d25330520953f8))
* report failed session revocation in the CLI ([430606d](https://github.com/maltzsama/dagster-authkit/commit/430606de2e624c816b26d79e40af260d075b8c6e))
* review comments ([50d4b63](https://github.com/maltzsama/dagster-authkit/commit/50d4b63d979984bd3e8c7a16b8ba344349cc478c))
* review comments ([fc94317](https://github.com/maltzsama/dagster-authkit/commit/fc943175ef32d0b3146eddd9c9e96a3d1f4eef2d))
* review comments ([3fe8190](https://github.com/maltzsama/dagster-authkit/commit/3fe81908a5e560bdf9792d6fbfa443033f38f113))
* revoke Redis sessions when the session version is bumped ([01bf2b1](https://github.com/maltzsama/dagster-authkit/commit/01bf2b1fe459db0e46f0d20309a64e5b3f3ec802))
* revoke the presented session on logout even if it does not validate ([4d2b8f9](https://github.com/maltzsama/dagster-authkit/commit/4d2b8f94a136c2c3201172fdee3ba639e9ed22bb))
* **runs:** disable run attribution by default, use an AuthKit-owned tag key ([de87d60](https://github.com/maltzsama/dagster-authkit/commit/de87d601f25ab5079e208ee82935dc491542f085))
* set finite socket timeouts on the Redis session client ([b0ea298](https://github.com/maltzsama/dagster-authkit/commit/b0ea2985d27b55e8cb53778798af5a96f82e0cab))
* set up the SQL backend before looking up session versions ([fdc3894](https://github.com/maltzsama/dagster-authkit/commit/fdc38945c488b62b4eade401938c0ce9d8bd1c2f))
* show a login error instead of a 500 when no session can be created ([61f5d7c](https://github.com/maltzsama/dagster-authkit/commit/61f5d7ce3a29eeb6f51bce21857459dce48f4afb))
* stop login from writing back a stale user row ([c9bbda5](https://github.com/maltzsama/dagster-authkit/commit/c9bbda5ba4f24447b29f03bd7c044cea770fb0b5))


### Documentation

* explain why cookie sessions are issued without a DB version ([74d4e7b](https://github.com/maltzsama/dagster-authkit/commit/74d4e7b86e9c9b7a1633f123e99217c4e235fe30))

## [1.2.0](https://github.com/maltzsama/dagster-authkit/compare/v1.1.0...v1.2.0) (2026-10-10)


### Features

* let the Helm chart configure a Dagster workspace and instance ([9952bf0](https://github.com/maltzsama/dagster-authkit/commit/9952bf0fc0def87112d73278fec36cc92113ca32))
* let the Helm chart configure a Dagster workspace and instance ([d92f8e1](https://github.com/maltzsama/dagster-authkit/commit/d92f8e1c1ebb6c1a7bb3006aa9931905db8c807a)), closes [#21](https://github.com/maltzsama/dagster-authkit/issues/21)
* publish a container image to GHCR on release ([2f5a71d](https://github.com/maltzsama/dagster-authkit/commit/2f5a71d41b825d5ff81d292fafaf3bd52bebe48e))
* publish a container image to GHCR on release ([2817179](https://github.com/maltzsama/dagster-authkit/commit/2817179ce01719b1d3546911fdf5950a2a58f0df)), closes [#20](https://github.com/maltzsama/dagster-authkit/issues/20)
* publish the Helm chart to GHCR and prepare it for Artifact Hub ([ed29546](https://github.com/maltzsama/dagster-authkit/commit/ed29546c8efd3f1af023ce330a535604f08d7f87))
* publish the Helm chart to GHCR and prepare it for Artifact Hub ([780e53b](https://github.com/maltzsama/dagster-authkit/commit/780e53b6d09253fe5120471dbc541327d3a898df)), closes [#22](https://github.com/maltzsama/dagster-authkit/issues/22)


### Bug Fixes

* correct Helm chart template defects ([dd4c69c](https://github.com/maltzsama/dagster-authkit/commit/dd4c69ce780105ab5c0eee2e24ee5a56ff09da71))
* correct Helm chart template defects ([2121824](https://github.com/maltzsama/dagster-authkit/commit/212182488ac06fb92c10501717a744c35290df57)), closes [#19](https://github.com/maltzsama/dagster-authkit/issues/19)
* make the Helm chart start with default values ([06a1eb3](https://github.com/maltzsama/dagster-authkit/commit/06a1eb306960385f3b2e4551e35392d561630b9d))
* make the Helm chart start with default values ([fdb800c](https://github.com/maltzsama/dagster-authkit/commit/fdb800c4b3d488c1166f82029776f4f6aa3fd553)), closes [#18](https://github.com/maltzsama/dagster-authkit/issues/18)

## v1.1.0 (2026-10-10)

### Bug Fixes

- Harden service token header handling
  ([`82bc1ed`](https://github.com/maltzsama/dagster-authkit/commit/82bc1ed1ac3f5ae6b72a436dbeea015c4b29a28d))

### Chores

- Readme badges
  ([`4a61eb4`](https://github.com/maltzsama/dagster-authkit/commit/4a61eb4016b2c0cf04ed72fe4c0b3cb5a103f6e8))

### Features

- Add service token for non-interactive API clients
  ([`f80fffb`](https://github.com/maltzsama/dagster-authkit/commit/f80fffbb0fd91405ac6f54e97f46a76e4fabfe03))


## v1.0.1 (2026-08-23)

### Bug Fixes

- Update PyPI badges in README
  ([`be48181`](https://github.com/maltzsama/dagster-authkit/commit/be48181a1e521e47ce461766a43f4644c4fe4e39))

- Update upload-artifact to v5 to resolve Node 20 deprecation
  ([`9134fe4`](https://github.com/maltzsama/dagster-authkit/commit/9134fe4a6d748e758a36a7bda5598aa7b3dd3086))

### Chores

- Update tooling config for Ruff and Black
  ([`0e370c1`](https://github.com/maltzsama/dagster-authkit/commit/0e370c166f5e11f869ce88b24d813806f1d5adde))

### Continuous Integration

- Gate releases and consolidate publish workflow
  ([`513d7d4`](https://github.com/maltzsama/dagster-authkit/commit/513d7d4e080f57546658de33a472de6918499b60))

### Documentation

- Enable automated CHANGELOG and backfill v1.0.0 release notes
  ([`317a10f`](https://github.com/maltzsama/dagster-authkit/commit/317a10f7857abf6a93399ed68931e22b24f1e86d))

### Refactoring

- Apply linting fixes across codebase
  ([`4c26242`](https://github.com/maltzsama/dagster-authkit/commit/4c26242c917b52205ee09f2a50f9cdfea379c4c6))

- Clean up unused imports in tests
  ([`b299639`](https://github.com/maltzsama/dagster-authkit/commit/b299639fdaefe20c718e6e29aee0e380df8ce288))

- Remove unused imports and fix import ordering
  ([`23a5d8e`](https://github.com/maltzsama/dagster-authkit/commit/23a5d8e0f6c967d83d67a8877216452a586f7e8b))


## [1.0.0] - 2026-08-05

### Features

* **Helm Chart:** New production-ready Kubernetes chart under `helm/dagster-authkit/`, synced with the application's config (env vars, secrets, image tag) and wired into semantic-release versioning.

### Bug Fixes

* **CSRF:** Tokens now bound to the client via a double-submit signed cookie.
* **GraphQL parsing:** Fail closed on malformed batch payloads instead of erroring.
* **Metrics:** Added optional token-based protection for `/auth/metrics`; removed username/action labels to prevent unbounded cardinality.
* **RBAC deny-by-default:** `can_execute` and `DagsterAuthMiddleware` now deny unknown mutations with an `ADMIN` default role.
* **Rate limiting:** `check_and_record` made atomic via the backend method; added double-checked locking to the singleton; rate limiter `EXPIRE` now compatible with Redis 6.
* **LDAP:** Unbind connection in `_get_user_attributes` `finally`; safe LDAP attribute first-value extraction in `list_users`; scalar `_first_value` handling.
* **Sessions:** Hard cap on `_MAX_REVOKED` revoked-token store to prevent OOM; `CookieBackend` revocation capped.
* **Detection layer:** Check `Middleware.cls` attribute for Starlette compatibility.
* **Change role:** Restored `change-role` CLI command; pass operator identity to `change_role` audit.
* **Security headers:** Inject headers on all response paths.
* **Logging:** `exc_info=True` on `logger.error/critical` calls; HTML-escape user data before JSON injection.
* **Secret key:** Replace `print` with logging for auto-generated `SECRET_KEY` warning.
* **Proxy auth:** Removed trusted IP list from proxy auth log.
* **Helm:** Require explicit `image.tag` in the chart.

### CI / DevEx

* Semantic-release + uv-based workflows; fix docs deploy.
* Replace `[all]` extra with `[sqlite]` in CI to avoid native build deps.
* Restore `contents:write` for the semantic-release push; grant `actions:write` in the publish workflow.

### Testing

* Boosted coverage 44% → 52% (+98 tests).
* Added suites: detection layer, Redis rate limiter, metrics token gate, CookieBackend, CLI (24 tests), LDAP (64 tests), middleware (WebSocket/proxy/RBAC/helpers).

---
## [0.4.2] - 2026-07-17

### Bug Fixes

* **UI Injection (Starlette 1.x compat):** Fixed `TypeError: 'coroutine' object is not callable` when Dagster uses a sync `index_html_endpoint`. The patched handler now always awaits — previously the sync branch called `_inject_resilient_ui` (async) without `await`, returning an unawaited coroutine that Starlette could not invoke as a Response.
* **Middleware State Access:** Fixed silent injection skip on Starlette >=1.3.1 where `request.state` is backed by a plain dict. Now checks both `request.scope["state"]` (dict) and `request.state` (State object) for the authenticated user.
* **CSP Nonce Support:** Copied the `<script nonce="...">` from Dagster's existing scripts to injected blocks, fixing UI injection breakage on Dagster deployments with Content Security Policy nonces.

---

## [0.4.1] - 2026-07-14

### Bug Fixes

* **Bootstrap:** Admin username now configurable via `DAGSTER_AUTH_ADMIN_USER` (default: `admin`). Previously the username was hardcoded, making the documented `DAGSTER_AUTH_ADMIN_USER` env var non-functional.

---

## [0.4.0] - 2026-07-13

### Major Changes

**Cross-Pod Session Revocation (DB-backed)**

* Added `session_version` column to `users` table — bumps on `change_password`, `change_role`, `delete_user`
* `CookieBackend` now reads version from DB (with 10s TTL cache) for multi-pod safe revocation without Redis
* Automatic migration on first boot for existing databases
* Non-SQL backends get a `WARNING` about single-pod limitation

**Pure ASGI Middleware**

* Rewrote `DagsterAuthMiddleware` from `BaseHTTPMiddleware` to pure ASGI
* WebSocket connections (GraphQL subscriptions at `/graphql`) now authenticated via session cookie
* Unauthenticated WS connections closed with code 4001
* CORS preflight (`OPTIONS`) passes through before auth check

**RBAC: Deny-by-Default**

* Unknown GraphQL mutations now require `ADMIN` by default (was: open to `VIEWER`)
* Configurable via `DAGSTER_AUTH_UNKNOWN_MUTATION_ROLE`
* `operationName` support — multi-operation documents only check the named operation
* REST write minimum role configurable via `DAGSTER_AUTH_REST_WRITE_ROLE`

### Security Hardening

* **CSRF protection** — Signed double-submit cookie on login form (stateless, works multi-pod)
* **XSS prevention** — `html.escape()` on all user-controlled values in login and 403 pages
* **Open redirect hardening** — Protocol-relative URLs (`//evil.com`) blocked
* **Empty password rejection** — All backends refuse empty passwords (prevents unauthenticated LDAP binds)
* **Password hash compatibility** — Accepts `$2a$`/`$2y$` bcrypt prefixes in addition to `$2b$`
* **Proxy trust enforcement** — `DAGSTER_AUTH_PROXY_TRUSTED_IPS` required in proxy mode
* **Username sanitization** — Applied in SQL `add_user` (was only in web route)
* **Metrics hardening** — Removed `username` from metric labels (prevented info leak via `/metrics`)

### Core Improvements

* **Patch resilience** — Async/sync detection via `iscoroutinefunction`, `try/except` fallback to vanilla Dagster, idempotency guard
* **Backend instance caching** — Backend connections reused across requests (prevents connection pool exhaustion)
* **Dual rate-limiting** — Independent limits per username AND per IP
* **Unified role serialization** — `AuthUser.to_dict()` uses `role.value` (int) for cross-backend consistency
* **LDAP fixes** — Connection leak fixed (`try/finally`), timeout on all connections, single-value attribute handling
* **Health check** — Database check works for both `sql` and `sqlite` backends via cached Peewee connection
* **OAuth stub** — `OAuthBackend` class implemented (was empty file causing import errors)
* **Blocking I/O** — `backend.authenticate()` runs via `run_in_threadpool` to avoid event loop starvation

### Bug Fixes

* `change_role` now revokes sessions (was missing `revoke_all` call)
* Audit JSON now reflects actual method/path for REST denials (was hardcoded `POST /graphql`)
* `_find_user_dn` connection cleanup on LDAP exceptions
* Non-dict GraphQL payloads rejected with 400 instead of AttributeError
* CLI `delete-user` message corrected (soft-delete, not permanent)
* `verify_patches()` checks sentinel (was always returning `True`)
* Bare `except:` replaced with explicit exception types
* Portuguese comments translated to English
* `datetime.utcnow()` replaced with `datetime.now(timezone.utc)`
* `InMemoryRateLimiter` prunes empty entries to prevent memory leak

### Testing

* 258 unit + integration tests across 14 test files
* Multi-pod integration tests (session + CSRF portability)
* `operationName` and fragment traversal tests for GraphQL analyzer
* Security regression tests (empty password, XSS escape, open redirect, RBAC default-deny)

### Configuration Changes

**New Environment Variables:**
```bash
DAGSTER_AUTH_UNKNOWN_MUTATION_ROLE   # Role for unrecognized mutations (default: ADMIN)
DAGSTER_AUTH_REST_WRITE_ROLE         # Minimum role for REST write requests (default: EDITOR)
DAGSTER_AUTH_PROXY_TRUSTED_IPS       # Comma-separated proxy IPs (REQUIRED in proxy mode)
DAGSTER_AUTH_PROXY_TRUST_ALL         # Opt-in to proxy mode without IP allowlist (default: false)
```

### Breaking Changes

* **`SECRET_KEY` is now required in production.** Server refuses to start without it.
* **Proxy mode requires `DAGSTER_AUTH_PROXY_TRUSTED_IPS`** or explicit `TRUST_ALL=true`.
* **`AuthUser.to_dict()` now serializes role as int** (`40`) instead of string (`"ADMIN"`). `from_dict()` handles both formats (backward-compatible).
* **Database migration** — `session_version` column added to `users` table. Automatic on boot; manual fallback documented.
* **Default RBAC posture changed** — Unknown mutations now require `ADMIN` instead of being open.
* **`SESSION_COOKIE_SECURE` now defaults to `true`** (was `false`).

---

## [0.3.0] - 2026-02-14

### Major Changes

**Proxy Authentication Mode (Stable)**

* Added `ProxyAuthBackend` for delegating authentication to external reverse proxies (Authelia, Traefik, Caddy, oauth2-proxy)
* User identity extracted from HTTP headers (`Remote-User`, `Remote-Groups`, `Remote-Email`, `Remote-Name`)
* Configurable group-to-role mapping via `DAGSTER_AUTH_PROXY_GROUP_PATTERN`
* Logout endpoint now redirects to external provider logout URL in proxy mode
* Smart group header parser handles JSON arrays, LDAP DNs, CSV, and mixed delimiters

**Kubernetes Deployment (Examples)**

* Complete Minikube example with full SSO stack:
  * OpenLDAP with pre-seeded users and RBAC groups
  * Authelia configured with LDAP backend
  * Caddy as reverse proxy with TLS termination and forward auth
  * Dagster-AuthKit in proxy mode
* Comprehensive Makefile with build, deploy, connect, and monitoring targets
* Critical Kubernetes fixes documented:
  * `enableServiceLinks: false` to prevent deprecated env vars
  * Separate `/data` volume with `emptyDir` for writable storage
  * LoadBalancer service for proper HTTPS exposure
  * Sequential LDIF imports via ConfigMap with numbered files

**Authelia + Caddy Example (Docker)**

* Complete SSO integration with Authelia, Caddy, and OpenLDAP
* Caddy configured with `forward_auth` and header injection
* Test users with password123 mapped to RBAC roles (admin, editor, launcher, viewer)
* Optional `users_database.yml` for testing without LDAP

### Enhancements

**GraphQL Analysis**

* Replaced fragile regex parser with official `graphql-core` AST parser
* Added `GraphQLMutationAnalyzer` for accurate mutation detection
* Handles aliases, multiple mutations, and complex queries properly
* Added `list-permissions` CLI command to display RBAC matrix

**Redis Operations**

* Atomic `expire` with `nx=True` in rate limiter (sets TTL only on first increment)
* Fixed session revocation: properly clean user token sets before deletion
* Added Redis URL format validation in config

**Code Organization**

* Centralized all UI templates (HTML/CSS/JS) in `utils/templates.py`
* Removed 600+ lines of inline strings from routes and patch modules
* Cleaner separation between logic and presentation

**Observability**

* Added RBAC decision tracking via `track_rbac_decision()`
* Metrics now count allowed/denied mutations per role and action
* Better error logging with query truncation for debugging

### Documentation & Examples

* New `examples/authelia/` - Complete Authelia + Caddy + LDAP stack
* New `examples/kubernetes/` - Same stack running on Minikube
* Updated `examples/ldap/` with better OpenLDAP configuration
* Added `list-permissions` to CLI documentation
* Clearer backend matrix with proxy mode status

### Bug Fixes

* **GraphQL:** Replaced generic `unknown_mutation` with explicit `__UNPARSEABLE_QUERY__` sentinel
* **Middleware:** Fixed incorrect header extraction in proxy mode
* **Session:** Redis session revocation now properly removes user token mappings
* **Rate Limiter:** TTL now set correctly only on first attempt

### Configuration Changes

**New Environment Variables:**
```bash
# Proxy Mode
DAGSTER_AUTH_PROXY_USER_HEADER       # Header for username (default: Remote-User)
DAGSTER_AUTH_PROXY_GROUPS_HEADER     # Header for groups (default: Remote-Groups)
DAGSTER_AUTH_PROXY_EMAIL_HEADER      # Header for email (default: Remote-Email)
DAGSTER_AUTH_PROXY_NAME_HEADER       # Header for display name (default: Remote-Name)
DAGSTER_AUTH_PROXY_GROUP_PATTERN     # Pattern for LDAP group mapping
DAGSTER_AUTH_PROXY_LOGOUT_URL        # External logout URL for proxy mode
```

### Breaking Changes

* **GraphQL Error Format:** Unparseable queries now return `__UNPARSEABLE_QUERY__` instead of generic fallback
* **Redis Session Format:** Session data structure updated; existing Redis sessions will be invalidated on upgrade

---

## [0.2.0] - 2026-01-28

### Major Changes

**Multi-Backend Support (SQL & Redis)**

* Added **Peewee ORM** support, enabling connection to **PostgreSQL**, **MySQL**, and **MariaDB**.
* Added **Redis** backend for production-grade session storage (fixes the issue of logouts on server restart).
* Introduced `DAGSTER_AUTH_DB_CONNECTION_URL` for flexible database configuration.

**LDAP Integration (Experimental)**

* Added `ldap3` based backend for Active Directory/LDAP integration.
* *Note: Marked as Experimental/Alpha pending community validation.*

**Refined RBAC (4 Levels)**

* **New Role:** Added `LAUNCHER` role.
* **Updated Hierarchy:**
1. **Admin:** Full control.
2. **Editor:** Can edit code/assets and manage runs.
3. **Launcher:** Can launch/retry runs but cannot modify code/assets (New).
4. **Viewer:** Read-only access (GraphQL mutations blocked).



### Enhancements

**Health & Observability**

* **Fixed:** `/auth/health` and `/auth/metrics` endpoints were previously returning 404 due to middleware misconfiguration. They are now intercepted correctly.
* Health checks now return status for the specific backend in use (SQL, Redis, or LDAP).

**Developer Experience**

* Added `examples/` directory with ready-to-use Docker Compose stacks:
* `quickstart-sqlite`: Zero config.
* `postgresql_redis`: Production reference architecture.
* `ldap`: Local OpenLDAP testing setup.


* Added `Makefile` in example directories for easy startup (`make up`).

### Bug Fixes

* **Middleware Dispatch:** Fixed a critical bug where `call_next` was invoked for internal endpoints (`/auth/health`), causing Dagster to return 404.
* **Dependency Management:** Clarified optional dependencies in `pyproject.toml` (install via `[postgresql]`, `[redis]`, etc).

### Breaking Changes

* **Project Status:** Downgraded status label from "General Availability" to **BETA**. Use in production at your own risk.
* **RBAC Logic:** Existing users in database might need role migration if custom roles were manually hacked (standard roles map automatically).

---

## [0.1.0] - 2026-01-25

### Initial Release

First working version of dagster-authkit - community authentication for Dagster OSS.

### Features

**Authentication System**

- SQLite-based authentication backend with bcrypt password hashing
- Login/logout pages with clean UI
- Session management using cryptographically signed cookies (itsdangerous)
- Rate limiting for brute-force protection (5 attempts per 5 minutes)
- Automatic session expiration (24h default, configurable)

**Role-Based Access Control (RBAC)**

- Three roles: admin, editor, viewer
- GraphQL mutation detection and blocking for non-editors
- Proper error responses that stop UI loading states
- Viewer role can see everything but cannot modify (read-only)

**User Management CLI**

- `dagster-authkit init-db` - Initialize database with optional admin user
- `dagster-authkit add-user` - Add users with roles
- `dagster-authkit list-users` - List all users
- `dagster-authkit change-password` - Change user passwords
- `dagster-authkit delete-user` - Soft-delete users

**Audit Logging**

- Structured JSON audit logs to stdout
- Tracks: login attempts, logout, access control decisions, password changes, user management
- Ready for log aggregation systems (Datadog, Splunk, CloudWatch, ELK)

**Security Features**

- Bcrypt password hashing with SHA-256 pre-hash (prevents BCrypt 72-byte limit issues)
- Constant-time password comparison (timing attack prevention)
- Security headers: X-Frame-Options, CSP, X-Content-Type-Options
- Open redirect protection
- Username sanitization
- CSRF token generation (foundation for future CSRF protection)

**Monkey-Patching System**

- Dagster API compatibility detection layer
- Non-invasive middleware injection (first layer in ASGI stack)
- Route injection for /auth/* endpoints
- UI injection - user menu in Dagster sidebar with username, role, and logout

**Health & Monitoring**

- `/auth/health` - Unified health check endpoint
- `/auth/health?type=live` - Kubernetes liveness probe
- `/auth/health?type=ready` - Kubernetes readiness probe
- `/auth/metrics` - Basic metrics (login attempts, uptime, etc.)

**Docker/Kubernetes Support**

- Admin user bootstrap via environment variables
- `DAGSTER_AUTH_ADMIN_USER`, `DAGSTER_AUTH_ADMIN_PASSWORD` for IaC deployments
- Automatic database initialization on first run

### Architecture

**Modular Structure**

- `dagster_authkit/core/` - Core patching and middleware
- `dagster_authkit/auth/` - Authentication backends and security
- `dagster_authkit/api/` - Routes and health checks
- `dagster_authkit/cli/` - User management CLI
- `dagster_authkit/utils/` - Config, audit, logging

**Plugin System**

- Backend discovery via setuptools entry points
- Easy to add custom backends without modifying core code
- Dummy backend for development (admin/admin, editor/editor, viewer/viewer)

### Dependencies

**Core**

- `dagster>=1.10.0,<2.0.0`
- `dagster-webserver>=1.10.0,<2.0.0`
- `starlette>=0.27.0`
- `itsdangerous>=2.1.0`
- `python-multipart>=0.0.6`

**Optional**

- `bcrypt>=4.0.0` - For SQLite backend

### Known Issues

- **Monkey-patching fragility** - May break across Dagster versions (tested on 1.10-1.12)
- **In-memory rate limiting** - Does not work across multiple instances (use Redis for distributed)
- **GraphQL mutation detection** - Regex-based, may have edge cases
- **No fine-grained permissions** - Only 3 roles (admin/editor/viewer)
- **LDAP backend** - Stub only, not implemented
- **OAuth backend** - Stub only, not implemented

### Documentation

- README.md with quick start guide
- Inline code documentation (docstrings)
- CLI help messages (`dagster-authkit --help`)

### Configuration

All configuration via environment variables:

- Session management (SECRET_KEY, SESSION_MAX_AGE, cookie settings)
- Backend selection (AUTH_BACKEND)
- Rate limiting (RATE_LIMIT_*, configurable attempts/window)
- Audit logging (AUDIT_LOG_ENABLED)
- Admin bootstrap (ADMIN_USER, ADMIN_PASSWORD)

### Breaking Changes

N/A - Initial release

---

## [Unreleased]

### Planned Features

- Helm chart for Kubernetes deployments
- OIDC backend (native, beyond proxy mode)
- Fine-grained asset-level RBAC
