# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.13.2](https://github.com/davidban77/rastreo/compare/v0.13.1...v0.13.2) (2026-12-14)


### Bug Fixes

* **cli:** keep log lines out of a merged JSON capture ([#312](https://github.com/davidban77/rastreo/issues/312)) ([dbdf329](https://github.com/davidban77/rastreo/commit/dbdf3299729c50f20de9cdc8de6578cebae8b2ff))

## [0.13.1](https://github.com/davidban77/rastreo/compare/v0.13.0...v0.13.1) (2026-12-13)


### Bug Fixes

* **deps:** clear cargo audit with russh 0.66.1 and patched crates ([#308](https://github.com/davidban77/rastreo/issues/308)) ([6f077eb](https://github.com/davidban77/rastreo/commit/6f077eb3bca4efe71878ec06a15a9ed477b4e484))
* **deps:** pageant and rustix for GHSA-662x-8wvj-2276 and RUSTSEC-2026-0486 ([#311](https://github.com/davidban77/rastreo/issues/311)) ([d850f45](https://github.com/davidban77/rastreo/commit/d850f459fe49b173703f4ef09be14b0bfeba2988))


### Documentation

* **claude:** remove the Agent Workflow section ([#303](https://github.com/davidban77/rastreo/issues/303)) ([ee7b79e](https://github.com/davidban77/rastreo/commit/ee7b79edd9caab760b95d37b3e6c338124d110cc))


### CI/CD

* bump nats from 2.14-alpine to 2.15-alpine ([#296](https://github.com/davidban77/rastreo/issues/296)) ([bdbc29a](https://github.com/davidban77/rastreo/commit/bdbc29aa69dafa3dafa44755df0824fbd77c3926))
* bump taiki-e/install-action from 2.85.4 to 2.88.0 ([#302](https://github.com/davidban77/rastreo/issues/302)) ([08a0122](https://github.com/davidban77/rastreo/commit/08a0122fad1d834420edcce38bb84fe1ecb6ac97))

## [0.13.0](https://github.com/davidban77/rastreo/compare/v0.12.0...v0.13.0) (2026-08-06)


### Features

* **cli:** write a run report a script can read ([#275](https://github.com/davidban77/rastreo/issues/275)) ([92866ff](https://github.com/davidban77/rastreo/commit/92866ff700b824f83030d34c9f5cb09bc297db30))


### Bug Fixes

* **cli:** make -q mean the same thing on validate and catalog list ([#277](https://github.com/davidban77/rastreo/issues/277)) ([909b73d](https://github.com/davidban77/rastreo/commit/909b73d03c1d5d8546dfd3607a297bc3c90c9087))
* **core:** carry each of a target's addresses once ([#281](https://github.com/davidban77/rastreo/issues/281)) ([8551a58](https://github.com/davidban77/rastreo/commit/8551a583d0ee76312b44427fe37f505a18eb6bf2))
* **core:** skip a target no lookup can be written for instead of failing the run ([#278](https://github.com/davidban77/rastreo/issues/278)) ([c4a0b67](https://github.com/davidban77/rastreo/commit/c4a0b67533c9c0ebff0907a137ab50dec5002e04))
* **core:** warn when any two targets cover the same address ([#282](https://github.com/davidban77/rastreo/issues/282)) ([99b18d1](https://github.com/davidban77/rastreo/commit/99b18d1b5e4624c5346f2a8d7184d57a056d3ca7))
* **server:** bound every wait in the sink-probe tests so a lost race fails instead of hanging ([#280](https://github.com/davidban77/rastreo/issues/280)) ([cab3810](https://github.com/davidban77/rastreo/commit/cab3810d12d6234c4fb6e37ea7f7949eb60953a0))


### Documentation

* say what a scan id actually orders ([#274](https://github.com/davidban77/rastreo/issues/274)) ([16c7eff](https://github.com/davidban77/rastreo/commit/16c7effc8f2c94bf36f62f14178c63892d688546))
* say when a run report appears and when it does not ([#279](https://github.com/davidban77/rastreo/issues/279)) ([86293a6](https://github.com/davidban77/rastreo/commit/86293a69a2d3b2c806def0e41f69859e602ac828))

## [0.12.0](https://github.com/davidban77/rastreo/compare/v0.11.0...v0.12.0) (2026-08-03)


### Features

* **cli:** a run that skipped a scenario no longer reads as clean ([#272](https://github.com/davidban77/rastreo/issues/272)) ([3c6e347](https://github.com/davidban77/rastreo/commit/3c6e347c53231381710f5622629e3e2451b8dfcc))
* **cli:** show the encoder in the plan and refuse runs that probe nothing ([#261](https://github.com/davidban77/rastreo/issues/261)) ([62964b2](https://github.com/davidban77/rastreo/commit/62964b27b0ee40997fb4cf1dd16cb28cef8b3f0f))
* **core:** select fuser and classifier by name ([#259](https://github.com/davidban77/rastreo/issues/259)) ([1d53942](https://github.com/davidban77/rastreo/commit/1d539427917b83e77871b251a67b1953c6974609))
* **helm:** let a sink credential come from a Kubernetes Secret ([#244](https://github.com/davidban77/rastreo/issues/244)) ([2b4a023](https://github.com/davidban77/rastreo/commit/2b4a023ab1d128515ec17211afd9a6a4b6be6947))
* scan the targets that resolve instead of abandoning the run ([#270](https://github.com/davidban77/rastreo/issues/270)) ([e898137](https://github.com/davidban77/rastreo/commit/e8981372315c0db0dbaea06ba5ce47f8bc000ab6))
* **server:** make /readyz answer what it actually knows ([#252](https://github.com/davidban77/rastreo/issues/252)) ([96345a1](https://github.com/davidban77/rastreo/commit/96345a1440c3d6fbb6f9a0094b89679639374bcf))
* **server:** tell an authenticated caller why a scan failed ([#250](https://github.com/davidban77/rastreo/issues/250)) ([652414f](https://github.com/davidban77/rastreo/commit/652414f827d8b721e1d9e6bdc689394fff2b45da))


### Bug Fixes

* **ci:** gate every compose service and make UAT failures self-diagnosing ([#241](https://github.com/davidban77/rastreo/issues/241)) ([ba8d5a4](https://github.com/davidban77/rastreo/commit/ba8d5a476aa28967c324d2f9e27d10383ca97a7f))
* **cli:** keep chrome out of a record stream the shell has merged ([#262](https://github.com/davidban77/rastreo/issues/262)) ([73c5711](https://github.com/davidban77/rastreo/commit/73c5711eaf0055d8a2710039963c9185f3559132))
* **core:** a failing destination no longer starves a healthy one ([#247](https://github.com/davidban77/rastreo/issues/247)) ([1392de3](https://github.com/davidban77/rastreo/commit/1392de31f38a369fd1eef7d77eb404c182d7116b))
* **core:** bound the acks the NATS sink defers in batched mode ([#246](https://github.com/davidban77/rastreo/issues/246)) ([ea9dab6](https://github.com/davidban77/rastreo/commit/ea9dab626f53c035bc8932615fd545541b6e8ece))
* **core:** close the sink on every exit from a scan ([#249](https://github.com/davidban77/rastreo/issues/249)) ([f2d4f18](https://github.com/davidban77/rastreo/commit/f2d4f18e7f52a6907ed60e1e32c109c52e6cf899))
* **core:** keep every record a failed publish could not deliver ([#242](https://github.com/davidban77/rastreo/issues/242)) ([51a64fe](https://github.com/davidban77/rastreo/commit/51a64fecf11783dcc5c73974eb8d03c0b1f0a56e))
* **server:** measure readiness on a clock that cannot jump, and plan the destination the scan uses ([#265](https://github.com/davidban77/rastreo/issues/265)) ([fc3e5e2](https://github.com/davidban77/rastreo/commit/fc3e5e28f8322b1a3856908280c27d08aa2ecb99))
* **server:** retry a sink that failed to build instead of giving up ([#251](https://github.com/davidban77/rastreo/issues/251)) ([4e6fd07](https://github.com/davidban77/rastreo/commit/4e6fd072ef3eed7f7d2ef75b9009cfde3adfa2ff))


### Performance

* **core:** stop allocating per rule while classifying a record ([#271](https://github.com/davidban77/rastreo/issues/271)) ([2da7028](https://github.com/davidban77/rastreo/commit/2da70282bdfdc5f4fb76b22c7de0add93e549f5f))
* **core:** stop recompiling the baked classifier rules on every plan ([#267](https://github.com/davidban77/rastreo/issues/267)) ([c162193](https://github.com/davidban77/rastreo/commit/c162193113e047d80a366d755b026c72d7b79f59))


### Documentation

* record how a breaking change reaches the release notes ([#239](https://github.com/davidban77/rastreo/issues/239)) ([8ebb8f8](https://github.com/davidban77/rastreo/commit/8ebb8f8379c0711d0188ce7ca4b794ccb2015ab0))


### Miscellaneous

* make the tooling report what it actually checked ([#264](https://github.com/davidban77/rastreo/issues/264)) ([34679fb](https://github.com/davidban77/rastreo/commit/34679fbeb097f2388807977c6d8c96c3e23bee49))


### CI/CD

* assert the chart renders before publishing it ([#245](https://github.com/davidban77/rastreo/issues/245)) ([bb1f117](https://github.com/davidban77/rastreo/commit/bb1f1174dfcdec6dc4232d75e29922ba88ab0768))
* bump taiki-e/install-action from 2 to 2.85.4 ([#254](https://github.com/davidban77/rastreo/issues/254)) ([3d1e71d](https://github.com/davidban77/rastreo/commit/3d1e71dbf30ce237322283ca822b2e24a832f8fe))
* lint every crate with each feature in isolation ([#243](https://github.com/davidban77/rastreo/issues/243)) ([16a4ddc](https://github.com/davidban77/rastreo/commit/16a4ddc36ddc66e3f6e813886ab528871b950c0d))


### Refactoring

* **core:** derive kind vocabularies from one list ([#260](https://github.com/davidban77/rastreo/issues/260)) ([ccd02bf](https://github.com/davidban77/rastreo/commit/ccd02bf0ba658897e140ccbf6150cc09a8250e9e))
* **core:** give the plan one entry point and a bounded cost ([#266](https://github.com/davidban77/rastreo/issues/266)) ([515b031](https://github.com/davidban77/rastreo/commit/515b031d5cebb699945aa05444b2beed47d80e04))
* **core:** give the sink buffers a type that keeps their own discipline ([#248](https://github.com/davidban77/rastreo/issues/248)) ([bde3d92](https://github.com/davidban77/rastreo/commit/bde3d92cd766bf29c0d14e5d0f2e06790aec7d46))
* **core:** plan a scan from the resolution the scan will use ([#263](https://github.com/davidban77/rastreo/issues/263)) ([f75edd2](https://github.com/davidban77/rastreo/commit/f75edd283a15c45a81d119040ad9b5ce367312f5))
* read configuration through an injected environment ([#268](https://github.com/davidban77/rastreo/issues/268)) ([db4a855](https://github.com/davidban77/rastreo/commit/db4a855cc4f54dcc008a4defd091e775312715fc))

## [0.11.0](https://github.com/davidban77/rastreo/compare/v0.10.0...v0.11.0) (2026-07-30)


### ⚠ BREAKING CHANGES

* **core:** `Encoder` and `Sink` gained required methods ([#230](https://github.com/davidban77/rastreo/issues/230))
* **core:** service banners no longer set `platform` or `os_version` ([#233](https://github.com/davidban77/rastreo/issues/233))
* **core:** the `oui_enrichment` fuser is removed ([#234](https://github.com/davidban77/rastreo/issues/234))

`Encoder::encode_link` and `Encoder::encode_profile` are now required. They previously defaulted to NDJSON framing, so an encoder that did not override them emitted raw JSON objects into its own output stream, interleaved with whatever it actually produces; those bodies now live on `NdjsonEncoder`. `Sink::last_write_delivered` is required too and carries a contract: `true` only once the bytes of the most recent write have been accepted by the destination, `false` while they sit in a local buffer. A custom `Encoder` or `Sink` will not compile until it implements these. For a format with no link or collection-profile representation, implement the method and return `Ok(())` without writing — the emit path skips empty buffers.

That contract also changes what the built-in sinks report, which no compile error will tell you. The file and stdout sinks both wrap a `BufWriter` and previously inherited the `true` default, claiming delivery for bytes still in memory; they now report `false` from each write until a successful `flush`. The memory sink reports `false` for a write its byte cap dropped, the tee sink recomputes its answer across children on flush and close, and the Kafka and NATS sinks track the claim on the link and collection-profile streams alongside the device stream.

Service banners no longer guess a device's OS. An SSH or HTTP banner names the software listening on a port, not the machine underneath it — a Nokia SR Linux switch answers SSH from a Debian-packaged OpenSSH — so banner rules now populate only `ssh_version`, `http_server`, and `http_version`, and leave `platform` and `os_version` to SNMP `sysDescr`, the one signal where a device describes itself. Records that previously came back with `platform: linux` off a banner now come back with `platform: null` and the same software fields as before. If your estate is one where the banner does imply the OS, `baked_platform_rules_with_banner_heuristics()` restores the old behaviour, and the equivalent YAML is on the classification page. `http_version` is now bound to the `http_server` it versions, so a record can no longer report one server's version under another server's name.

The `oui_enrichment` fuser is removed, along with the `oui` Cargo feature and the bundled Wireshark `manuf` snapshot — release binaries are about 900 KB smaller. Vendor identity now comes from `mib_enrichment`, which matches an SNMP `sysObjectID` exactly instead of guessing from a MAC address prefix. A config that still names `oui_enrichment` is rejected with that message on every surface that accepts configuration — scenario files, `POST /scans`, and the server's sink config — rather than falling through to an unknown-variant error. Point `mib_enrichment`'s `data_path` at an overlay mapping your fleet's `sysObjectID` values to vendor, model, and product family; records that previously got a `manufacturer` from the MAC prefix alone report `null` until that overlay covers them. Drop `oui` from any `--features` list or Docker build argument. `mib_enrichment` now fills `model` and `product_family` under the same write-if-empty rule it already used for `manufacturer`, so stacked enrichers keep the innermost answer for every field.

### Features

* **core:** expand secret references in the server's sink config ([#238](https://github.com/davidban77/rastreo/issues/238)) ([58127ae](https://github.com/davidban77/rastreo/commit/58127ae15a99844614300aed7abd300ddfef7da2))
* **core:** give platform and role rules one evidence vocabulary ([#232](https://github.com/davidban77/rastreo/issues/232)) ([4fb0d85](https://github.com/davidban77/rastreo/commit/4fb0d858310f9691a9179526b8014c64899fd780))
* **core:** remove OUI enrichment ([#234](https://github.com/davidban77/rastreo/issues/234)) ([b1d5b93](https://github.com/davidban77/rastreo/commit/b1d5b93b8c747a2d2b392d340f4972e33008e660))
* **core:** require sinks and encoders to state what they did ([#230](https://github.com/davidban77/rastreo/issues/230)) ([2cbd884](https://github.com/davidban77/rastreo/commit/2cbd8848533ab60e8809e7797dec41dc0b12cb8c))
* **core:** stop service banners guessing a device's OS ([#233](https://github.com/davidban77/rastreo/issues/233)) ([222e5e7](https://github.com/davidban77/rastreo/commit/222e5e75204d4c9a0b92c84ede90a48f7d5ba73d))


### Bug Fixes

* **ci:** keep Cargo.lock in step with the release version ([#237](https://github.com/davidban77/rastreo/issues/237)) ([5439e44](https://github.com/davidban77/rastreo/commit/5439e4488e4a98f6cf1a5cf77a6ea857ac10ece3))


### Performance

* **core:** render RFC 3339 timestamps without allocating ([#235](https://github.com/davidban77/rastreo/issues/235)) ([6d3b7e8](https://github.com/davidban77/rastreo/commit/6d3b7e827521718969099c45b4bc92ccd76adf83))


### Miscellaneous

* report perf commits in the changelog ([#236](https://github.com/davidban77/rastreo/issues/236)) ([5a9a919](https://github.com/davidban77/rastreo/commit/5a9a919c57280ed6c2a9b0425d6970be53568b29))

## [0.10.0](https://github.com/davidban77/rastreo/compare/v0.9.0...v0.10.0) (2026-07-28)


### ⚠ BREAKING CHANGES

* **core:** require every sink to declare its kind ([#227](https://github.com/davidban77/rastreo/issues/227))

`Sink::kind()` lost its default body and is now a required trait method, so an `impl Sink` outside this workspace no longer compiles until it returns a `SinkType`. The old default claimed `SinkType::Memory`, and because `Sink::requires_structured_records` reads `kind()`, a custom sink backed by a broker silently inherited permission to accept the aligned-text table encoder and publish space-padded rows to its topic. Declaring the kind moves that from a runtime surprise to a compile error.

### Features

* **cli:** add run banners, colour grammar, and a working --quiet ([#219](https://github.com/davidban77/rastreo/issues/219)) ([4e106cb](https://github.com/davidban77/rastreo/commit/4e106cbba95aec1a7c721bde2719d708882f322b))
* **cli:** default stdout to a table and add --format ([#228](https://github.com/davidban77/rastreo/issues/228)) ([26b4115](https://github.com/davidban77/rastreo/commit/26b4115a70673dec28d9ea6364d96e543550aabb))
* **cli:** select probers by kind and make --port optional ([#222](https://github.com/davidban77/rastreo/issues/222)) ([685ae08](https://github.com/davidban77/rastreo/commit/685ae0877639ccc098bb71db70512b4be932103d))
* **core:** add probe-kind selection and expansion ([#218](https://github.com/davidban77/rastreo/issues/218)) ([6c0fbb4](https://github.com/davidban77/rastreo/commit/6c0fbb4f8a46e9d50d586ab73c3c1350e1a37598))
* **core:** classify platform and role by default ([#220](https://github.com/davidban77/rastreo/issues/220)) ([06aaf72](https://github.com/davidban77/rastreo/commit/06aaf728550e4bde89f7c32697ae519c4ea37326))
* **core:** render device records as a fixed-width table ([#225](https://github.com/davidban77/rastreo/issues/225)) ([cc9fe58](https://github.com/davidban77/rastreo/commit/cc9fe581e978f331ac1d116a6d57fa72d60b121b))
* **core:** require every sink to declare its kind ([#227](https://github.com/davidban77/rastreo/issues/227)) ([6320e39](https://github.com/davidban77/rastreo/commit/6320e399a9f1f6619aec36f5704bbacbe9bde75e))


### Bug Fixes

* **core:** stop errors printing their message twice ([#224](https://github.com/davidban77/rastreo/issues/224)) ([15b3e84](https://github.com/davidban77/rastreo/commit/15b3e84f50c01ab46553f5721b9bae0db8c314aa))
* sync Cargo.lock with the 0.9.0 workspace version ([#216](https://github.com/davidban77/rastreo/issues/216)) ([acb7e8f](https://github.com/davidban77/rastreo/commit/acb7e8f5a74906441ab8e505506e0dc26aecafc1))


### Documentation

* align the pages the CLI overhaul left behind ([#229](https://github.com/davidban77/rastreo/issues/229)) ([c8c4b00](https://github.com/davidban77/rastreo/commit/c8c4b002a76217da7df6d30efa57799bf269bad0))
* drop the upgrade note from the changelog page ([#223](https://github.com/davidban77/rastreo/issues/223)) ([63b3f9d](https://github.com/davidban77/rastreo/commit/63b3f9d7af2cc25550eb7b85168763674690badb))


### CI/CD

* move cargo audit to a dedicated scheduled workflow ([#214](https://github.com/davidban77/rastreo/issues/214)) ([ac9be8f](https://github.com/davidban77/rastreo/commit/ac9be8f5abc00144b4d6e363dbd859ec46082612))


### Refactoring

* **cli:** move terminal output into cli/output/ ([#217](https://github.com/davidban77/rastreo/issues/217)) ([5da8ea5](https://github.com/davidban77/rastreo/commit/5da8ea58899c5ecbbd2b0c32d1376dbe4cbce6bc))

## [0.9.0](https://github.com/davidban77/rastreo/compare/v0.8.0...v0.9.0) (2026-07-26)


### Features

* **checkpoint:** resume checkpoint contract + eligibility guards ([#189](https://github.com/davidban77/rastreo/issues/189)) ([08aa376](https://github.com/davidban77/rastreo/commit/08aa376190d9468502758195aa6c542280914f46))
* **cli:** report scan progress for long discovery runs ([#187](https://github.com/davidban77/rastreo/issues/187)) ([a2c7298](https://github.com/davidban77/rastreo/commit/a2c72981c6bf62d9c1b1953fc322e6eedc8d504e))
* **cli:** resume an interrupted scan from a checkpoint ([#191](https://github.com/davidban77/rastreo/issues/191)) ([52658f6](https://github.com/davidban77/rastreo/commit/52658f63fd5d170fe441233dde00c37b91d63317))
* **cli:** write resume checkpoints during a scan ([#190](https://github.com/davidban77/rastreo/issues/190)) ([2052d93](https://github.com/davidban77/rastreo/commit/2052d93c6889a3658e2a73a65b8d5ad9a9852d74))
* **core:** make the identity correlation bucket-cap tunable and visible ([#204](https://github.com/davidban77/rastreo/issues/204)) ([29cfaaf](https://github.com/davidban77/rastreo/commit/29cfaaf769f9cc1cb9558917f18f9b83a29c7481))
* **fuser:** SNMP sysObjectID identity enrichment (mib_enrichment) ([#182](https://github.com/davidban77/rastreo/issues/182)) ([8fd2f93](https://github.com/davidban77/rastreo/commit/8fd2f935b46c620d5353b6cbc0536704fa737318))
* **gnmi:** discover LLDP topology over OpenConfig /lldp ([#179](https://github.com/davidban77/rastreo/issues/179)) ([bfbdd4d](https://github.com/davidban77/rastreo/commit/bfbdd4dd90d3637fd24187bc5cbc1d328faf82e8))
* **otlp:** custom headers on OTLP export (RASTREO_OTLP_HEADERS) ([#181](https://github.com/davidban77/rastreo/issues/181)) ([2df759b](https://github.com/davidban77/rastreo/commit/2df759b50a7258e9d96fc580aad74bacf132fc4e))
* **prober:** SNMP table-walk engine + lldp prober ([#176](https://github.com/davidban77/rastreo/issues/176)) ([addc7c5](https://github.com/davidban77/rastreo/commit/addc7c51be0eac58a3960a1c7b326240d1224f5a))
* **profile:** emit gNMI collection-profile records on a second stream ([#183](https://github.com/davidban77/rastreo/issues/183)) ([7ca5ab0](https://github.com/davidban77/rastreo/commit/7ca5ab08de377c36de3d9871718f8aa37e2bc345))
* **profile:** populate collection-profile suggestions from OpenConfig paths ([#184](https://github.com/davidban77/rastreo/issues/184)) ([b12861b](https://github.com/davidban77/rastreo/commit/b12861bc1ec41472ae40085a6b277eec1fd23d70))
* **resolver:** stream target resolution instead of materializing it ([#188](https://github.com/davidban77/rastreo/issues/188)) ([f661f31](https://github.com/davidban77/rastreo/commit/f661f31d48806fee6c6155aa6f149afa37b230ec))
* **topology:** emit device links as first-class LinkRecords ([#178](https://github.com/davidban77/rastreo/issues/178)) ([9e9ba07](https://github.com/davidban77/rastreo/commit/9e9ba07c9fbb64282dbee828e9e9b516db4f5cb0))


### Bug Fixes

* **fuser:** cap the identity correlator's per-bucket candidate blow-up ([#186](https://github.com/davidban77/rastreo/issues/186)) ([97c079d](https://github.com/davidban77/rastreo/commit/97c079dad069ff4b009d744cc43496bc97e6441d))
* **helm:** remove vestigial .Values.config mount ([#212](https://github.com/davidban77/rastreo/issues/212)) ([1dec46c](https://github.com/davidban77/rastreo/commit/1dec46cb1d3dd63558ce764d256fec1b9884e371))
* **prober:** retransmit ARP/NDP probes on no reply ([#180](https://github.com/davidban77/rastreo/issues/180)) ([29c3884](https://github.com/davidban77/rastreo/commit/29c388419e9d43c9cf7320e91e90c6383a0adad0))
* **scheduler:** bound run_scan slot memory to the concurrency window ([#185](https://github.com/davidban77/rastreo/issues/185)) ([6841f13](https://github.com/davidban77/rastreo/commit/6841f13bf401467d7dded293e20b1d117a51f3fa))


### Documentation

* brand the site green-and-slate and add freshness signals ([#196](https://github.com/davidban77/rastreo/issues/196)) ([caf7512](https://github.com/davidban77/rastreo/commit/caf7512513f22e4c70beebd6194a1b3b4f900446))
* correct stale counts, field references, and version strings ([#193](https://github.com/davidban77/rastreo/issues/193)) ([2efec7f](https://github.com/davidban77/rastreo/commit/2efec7f8d68f17be833056fb9cf26842c84beb7a))
* final polish — grid cards, collapsible detail, annotated example, fixed record ([#202](https://github.com/davidban77/rastreo/issues/202)) ([07c5956](https://github.com/davidban77/rastreo/commit/07c595619c5b854dfcc34a5c9941660089b05813))
* fix commands and examples that failed against the real stack ([#192](https://github.com/davidban77/rastreo/issues/192)) ([547c419](https://github.com/davidban77/rastreo/commit/547c419f2c232a52d118b2406c0919229e728126))
* fix the newcomer journey — nav order, a scenario-file bridge, page structure ([#200](https://github.com/davidban77/rastreo/issues/200)) ([8689d8f](https://github.com/davidban77/rastreo/commit/8689d8f98de3e7d232ca373a1479addf55884df3))
* make every probe page newcomer-legible ([#198](https://github.com/davidban77/rastreo/issues/198)) ([e042c00](https://github.com/davidban77/rastreo/commit/e042c00550f88ad21dfce2d9e4cb649904c2a44e))
* make the integrate section and identity page newcomer-legible ([#199](https://github.com/davidban77/rastreo/issues/199)) ([1f0643f](https://github.com/davidban77/rastreo/commit/1f0643fca4079eaf0ce1f67159cea9ef74d2f654))
* rebuild the landing page as a product landing ([#195](https://github.com/davidban77/rastreo/issues/195)) ([1853110](https://github.com/davidban77/rastreo/commit/185311005bcfb64f0ced4f3d99a38eccd1002790))
* render the discovery pipeline as a diagram ([#197](https://github.com/davidban77/rastreo/issues/197)) ([37054b7](https://github.com/davidban77/rastreo/commit/37054b72aee27d0f5b40089c308a9298071ee054))
* rewrite the glossary and expand abbreviation tooltips ([#194](https://github.com/davidban77/rastreo/issues/194)) ([acfcdfc](https://github.com/davidban77/rastreo/commit/acfcdfc3aa22e826b90d002acd50da8c81bb5c82))
* **schema:** describe wire-contract fields and render enum values in the reference ([#201](https://github.com/davidban77/rastreo/issues/201)) ([adcaf5a](https://github.com/davidban77/rastreo/commit/adcaf5ae4a0d6d09e674eafb9d5a141960bdebfb))


### CI/CD

* bump actions/setup-python from 6 to 7 ([#206](https://github.com/davidban77/rastreo/issues/206)) ([778bf2e](https://github.com/davidban77/rastreo/commit/778bf2e3316b486eeb88662cd9ea799114dc7735))


### Refactoring

* **core:** collapse run_discovery entry points into RunOptions builder ([#205](https://github.com/davidban77/rastreo/issues/205)) ([6fdf414](https://github.com/davidban77/rastreo/commit/6fdf4145b80600c156c95d5452c07abe297d608b))
* **core:** unify the multi-port fault-latch rule in one helper ([#203](https://github.com/davidban77/rastreo/issues/203)) ([df3d2b1](https://github.com/davidban77/rastreo/commit/df3d2b14dbe0e5be10f8c50e91cf9a80c7d48aae))

## [0.8.0](https://github.com/davidban77/rastreo/compare/v0.7.0...v0.8.0) (2026-07-19)


### Features

* **observability:** OTLP trace export over the scan pipeline ([#172](https://github.com/davidban77/rastreo/issues/172)) ([daa97e9](https://github.com/davidban77/rastreo/commit/daa97e933466eaee5d86702df60c0441ca52ed4f))
* **prober:** gNMI prober for gRPC device fingerprinting ([#174](https://github.com/davidban77/rastreo/issues/174)) ([03b4e57](https://github.com/davidban77/rastreo/commit/03b4e57a13023f455c722f1766b01b5f7c88e31c))
* **prober:** richer gNMI capture — encoding negotiation, path origin/keys, model org ([#175](https://github.com/davidban77/rastreo/issues/175)) ([0b7ac6e](https://github.com/davidban77/rastreo/commit/0b7ac6ea0bad389a99ad8dd4ef36ea747bf030a5))


### Bug Fixes

* **cli:** rastreo validate rejects invalid fuser config offline ([#161](https://github.com/davidban77/rastreo/issues/161)) ([88a98c8](https://github.com/davidban77/rastreo/commit/88a98c84d2f260abb524e832f1d3176963a81ea7))
* **container:** run under a hardened securityContext (permitted-only CAP_NET_RAW) ([#173](https://github.com/davidban77/rastreo/issues/173)) ([4dc5878](https://github.com/davidban77/rastreo/commit/4dc587847049b1853abb04b92ad8f21d834cdda8))


### CI/CD

* bump astral-sh/setup-uv from 5 to 7 ([#166](https://github.com/davidban77/rastreo/issues/166)) ([e122bce](https://github.com/davidban77/rastreo/commit/e122bceeebbe8ed2573d82927d366ffc70992fbd))


### Refactoring

* **fuser:** streaming-native ingest/finish Fuser contract ([#157](https://github.com/davidban77/rastreo/issues/157)) ([2b1747b](https://github.com/davidban77/rastreo/commit/2b1747b115e729a5cd7bf2b2689fb5c77392ba29))
* **scheduler:** run probers target-outer instead of prober-outer ([#159](https://github.com/davidban77/rastreo/issues/159)) ([397fabe](https://github.com/davidban77/rastreo/commit/397fabef9e4b5bfd876241ee08f3a95f22060ea9))

## [0.7.0](https://github.com/davidban77/rastreo/compare/v0.6.0...v0.7.0) (2026-07-16)


### Features

* **cli,server:** kind-derived probe-fault hints ([#122](https://github.com/davidban77/rastreo/issues/122)) ([425f468](https://github.com/davidban77/rastreo/commit/425f468af499d2e47b75c321f281487636c233ac))
* **cli:** add `catalog list` and `--dry-run-format json` ([#137](https://github.com/davidban77/rastreo/issues/137)) ([ffe3332](https://github.com/davidban77/rastreo/commit/ffe3332b700fddd017832be3e4b89904bcc2f47d))
* **cli:** offline `rastreo validate` + pure SinkConfig::validate ([#150](https://github.com/davidban77/rastreo/issues/150)) ([8986182](https://github.com/davidban77/rastreo/commit/8986182e59e892eb71ccc17c081a4090ec7df4cf))
* **core:** add DiscoveryPlan, the structured dry-run scan plan ([#132](https://github.com/davidban77/rastreo/issues/132)) ([56abc93](https://github.com/davidban77/rastreo/commit/56abc9376d51bfa53d087d02fcb522db365df27a))
* **prober:** capture TLS version, cipher suite, and ALPN signals ([#153](https://github.com/davidban77/rastreo/issues/153)) ([d2aa830](https://github.com/davidban77/rastreo/commit/d2aa8302d17986eccd775051f953737cbfcbcaf3))
* **prober:** opt-in retransmit (retries) for connectionless probers ([#128](https://github.com/davidban77/rastreo/issues/128)) ([af806cd](https://github.com/davidban77/rastreo/commit/af806cd6f18b92aa65bff4b67ce4501d950b162e))
* **prober:** typed probe faults carried as data on the outcome ([#121](https://github.com/davidban77/rastreo/issues/121)) ([c0bd10c](https://github.com/davidban77/rastreo/commit/c0bd10cb50c84c3950a19f66bc260323ed3acb7a))
* **scheduler:** probes-per-second pacing and honest concurrency naming ([#125](https://github.com/davidban77/rastreo/issues/125)) ([b958eda](https://github.com/davidban77/rastreo/commit/b958eda0be0c564b79b4b12745b4eedf35f03f72))
* **server:** 429 admission at the inflight cap, shutdown hard-timeout, env trims ([#134](https://github.com/davidban77/rastreo/issues/134)) ([5ac715e](https://github.com/davidban77/rastreo/commit/5ac715ecfc41b63a9c56bb98175f8a34c80cde71))
* **server:** bearer-token auth on POST /scans, secure by default ([#126](https://github.com/davidban77/rastreo/issues/126)) ([0c0d810](https://github.com/davidban77/rastreo/commit/0c0d8101e299eb899bc2dc9b86c51af5d4db6fc0))
* **server:** bound the POST /scans response size to prevent OOM ([#136](https://github.com/davidban77/rastreo/issues/136)) ([71d0d3a](https://github.com/davidban77/rastreo/commit/71d0d3a7f9e8be92bb3e77771ac69e68ca4247f1))
* **server:** POST /scans?dry_run=true returns the discovery plan ([#133](https://github.com/davidban77/rastreo/issues/133)) ([ecc4dcd](https://github.com/davidban77/rastreo/commit/ecc4dcde3d62c59ee74ef509657a3eab861f855c))
* **server:** target allow-list, aggregate host cap, and body limit on POST /scans ([#127](https://github.com/davidban77/rastreo/issues/127)) ([eca1153](https://github.com/davidban77/rastreo/commit/eca115374fe8c572dcac9174fe0e4d36d1efa02a))
* **sink:** Kafka TLS + SASL authentication ([#148](https://github.com/davidban77/rastreo/issues/148)) ([fa5a55f](https://github.com/davidban77/rastreo/commit/fa5a55fd133ae83242450687d08e9b3f0b80dac7))
* **sink:** retry the primary produce/publish before the DLQ ([#149](https://github.com/davidban77/rastreo/issues/149)) ([57fd32d](https://github.com/davidban77/rastreo/commit/57fd32d9f71ae83d7dbdf4f89f19cb59c07fbbfd))
* **sink:** typed sink errors carried at the failure site ([#124](https://github.com/davidban77/rastreo/issues/124)) ([97ad02a](https://github.com/davidban77/rastreo/commit/97ad02a559ceeb468a66bac0d965cdd33915e721))


### Bug Fixes

* **cli:** exit non-zero when any --file scenario fails ([#138](https://github.com/davidban77/rastreo/issues/138)) ([f3eca52](https://github.com/davidban77/rastreo/commit/f3eca524f4623793e66ee486c031ab2b7ce11343))
* **prober:** SSH prober offers legacy crypto to fingerprint legacy gear ([#152](https://github.com/davidban77/rastreo/issues/152)) ([12ca76c](https://github.com/davidban77/rastreo/commit/12ca76c33b790e5937123461285517cdffebb006))
* **prober:** unify the reachability contract across the prober fleet ([#119](https://github.com/davidban77/rastreo/issues/119)) ([5a04bba](https://github.com/davidban77/rastreo/commit/5a04bba24e44c630681788f47711cbeaedeb6bfd))
* **server:** abort in-flight probes when a scan is dropped, record timed-out scans ([#135](https://github.com/davidban77/rastreo/issues/135)) ([3d6b2e2](https://github.com/davidban77/rastreo/commit/3d6b2e24027c3addd9b510a7c1c81b5a809fa87c))
* **sink:** bound the Kafka broker connect + real-broker integration tests ([#151](https://github.com/davidban77/rastreo/issues/151)) ([5268def](https://github.com/davidban77/rastreo/commit/5268def246974f21acc2d431679caa77499c75eb))
* **sink:** one transport message per DeviceRecord ([#123](https://github.com/davidban77/rastreo/issues/123)) ([616c165](https://github.com/davidban77/rastreo/commit/616c165e8f0297377076ac7afd1ee25064fafb9c))


### Documentation

* **deploy:** de-pin stale chart/image versions, auto-bump one reference ([#140](https://github.com/davidban77/rastreo/issues/140)) ([d0fe897](https://github.com/davidban77/rastreo/commit/d0fe897d81272cc6fb711d9f531be7a517f78a22))
* **reference:** add a consolidated configuration reference page ([#143](https://github.com/davidban77/rastreo/issues/143)) ([55c6928](https://github.com/davidban77/rastreo/commit/55c6928f77d0f10b8e52b5bb4dbfe476a44a2819))


### Miscellaneous

* **deps:** adopt schemars 1.x; published schemas move to draft 2020-12 ([#145](https://github.com/davidban77/rastreo/issues/145)) ([19ad98d](https://github.com/davidban77/rastreo/commit/19ad98d4d98e6aa0dfca9e677935b0e4afb39f3f))
* drop false CSV claim, coerce Helm numeric env, doc catalog search order ([#129](https://github.com/davidban77/rastreo/issues/129)) ([5bbd26f](https://github.com/davidban77/rastreo/commit/5bbd26fbd5fa1cc5bd4bc5eaa6faa3d74a80dac7))
* **schema:** put dlq-envelope on draft 2020-12 for a consistent published set ([#146](https://github.com/davidban77/rastreo/issues/146)) ([bc24658](https://github.com/davidban77/rastreo/commit/bc24658cbf96aae7eb9ad886d4f6b38cb7eb488f))


### CI/CD

* bump actions/checkout from 4 to 7 ([#71](https://github.com/davidban77/rastreo/issues/71)) ([2b20158](https://github.com/davidban77/rastreo/commit/2b20158396ee4b35bdafa3d2a80e8d545db57faf))
* bump nats from 2.11-alpine to 2.14-alpine ([#113](https://github.com/davidban77/rastreo/issues/113)) ([ebc77f3](https://github.com/davidban77/rastreo/commit/ebc77f3d3c7ec0fef840da673999d0e7f3ad335b))
* bump peter-evans/create-pull-request from 7 to 8 ([#72](https://github.com/davidban77/rastreo/issues/72)) ([92a4c06](https://github.com/davidban77/rastreo/commit/92a4c069fe1c81a617c97b276e9ec7e37a7a7fad))
* **consumers:** run the reference consumers in CI and validate the published schema ([#147](https://github.com/davidban77/rastreo/issues/147)) ([3286837](https://github.com/davidban77/rastreo/commit/32868378ab73aa2c8e3ec6711d3aba26f5643dea))
* enforce feature isolation and a real MSRV ([#144](https://github.com/davidban77/rastreo/issues/144)) ([e62b77d](https://github.com/davidban77/rastreo/commit/e62b77d2781e90e27bfc579057d34eb6d5ad54fd))


### Refactoring

* **core:** share OTLP/tracing bootstrap behind a core `otlp` feature ([#141](https://github.com/davidban77/rastreo/issues/141)) ([d0527b0](https://github.com/davidban77/rastreo/commit/d0527b02a67fa49742b32bc26df27bf80b6f965e))
* **core:** share ScanMetadata across a scan's records via Arc ([#131](https://github.com/davidban77/rastreo/issues/131)) ([9f028ff](https://github.com/davidban77/rastreo/commit/9f028ffaf33324966c61990f343668b251a94682))
* **prober:** share one link-layer engine between ARP and NDP ([#156](https://github.com/davidban77/rastreo/issues/156)) ([5877c96](https://github.com/davidban77/rastreo/commit/5877c9696c9d3697edd73521dcc0f87110198d20))
* **server:** generate metrics from a single descriptor table ([#142](https://github.com/davidban77/rastreo/issues/142)) ([6b2ea24](https://github.com/davidban77/rastreo/commit/6b2ea24c63b99014c67c3199d6679323d8efd811))
* **sink:** rename NATS sink config to mirror the Kafka sink ([#130](https://github.com/davidban77/rastreo/issues/130)) ([b331e08](https://github.com/davidban77/rastreo/commit/b331e0875e6cc888beabf191fcf8c662bfc7d171))

## [0.6.0](https://github.com/davidban77/rastreo/compare/v0.5.0...v0.6.0) (2026-07-11)


### Features

* **classifier:** role rules classifier + 5 baked port heuristics ([#89](https://github.com/davidban77/rastreo/issues/89)) ([b5ea57f](https://github.com/davidban77/rastreo/commit/b5ea57f19011502febfa2a3b4ecb90803ee1f4a1))
* **classifier:** rules-based platform classifier + os_version field ([#88](https://github.com/davidban77/rastreo/issues/88)) ([7dbe50b](https://github.com/davidban77/rastreo/commit/7dbe50b53a7514324443f8f2c94306225d4ce956))
* **classifier:** three-dimensional platform / server / SSH split ([#94](https://github.com/davidban77/rastreo/issues/94)) ([fd26c12](https://github.com/davidban77/rastreo/commit/fd26c1259d387d2467d02edcafc0d1c99ab37387))
* **cli:** add --dry-run flag to rastreo discover ([#106](https://github.com/davidban77/rastreo/issues/106)) ([ab79332](https://github.com/davidban77/rastreo/commit/ab79332d13bcde6dd701408506c3e5f42db94267))
* **cli:** catalog references ([@name](https://github.com/name)) for reusable scenarios ([#110](https://github.com/davidban77/rastreo/issues/110)) ([e1f767f](https://github.com/davidban77/rastreo/commit/e1f767fab0776f9f68aaceae48b77af2571cd3ae))
* **cli:** runtime probe-error hints for common failure modes ([#108](https://github.com/davidban77/rastreo/issues/108)) ([8e5a7bd](https://github.com/davidban77/rastreo/commit/8e5a7bd9649f68a1e45ff0e1b31d3884fcc51052))
* **config:** env-var and file-tag secret expansion at scenario load ([#95](https://github.com/davidban77/rastreo/issues/95)) ([b350a68](https://github.com/davidban77/rastreo/commit/b350a685a26f0f9aa4c5984db565d0264cef352c))
* **core:** add versioned schema surface to DeviceRecord ([#74](https://github.com/davidban77/rastreo/issues/74)) ([095833a](https://github.com/davidban77/rastreo/commit/095833a601e3cc095ea2f6c68820d84a272ad809))
* **examples:** Infrahub reference consumer for DeviceRecord ingest ([#93](https://github.com/davidban77/rastreo/issues/93)) ([d22a67d](https://github.com/davidban77/rastreo/commit/d22a67d1c9800bcaf8a208201e5bd82e0748a78b))
* **examples:** Nautobot reference consumer for DeviceRecord ingest ([#92](https://github.com/davidban77/rastreo/issues/92)) ([a8aa95d](https://github.com/davidban77/rastreo/commit/a8aa95d3f15ee0d90606976f9b72366c4cbedcfd))
* **examples:** NetBox reference consumer for DeviceRecord ingest ([#91](https://github.com/davidban77/rastreo/issues/91)) ([26c99b6](https://github.com/davidban77/rastreo/commit/26c99b65d75a98e3c1112d6fddd4bd7a56af83e7))
* **fuser:** consume SshHostKey as third identity signal + cli_ssh UAT ([#81](https://github.com/davidban77/rastreo/issues/81)) ([7656387](https://github.com/davidban77/rastreo/commit/765638707a8718dfc2130eb36b364c35244f2c12))
* **fuser:** correlate multi-IP devices via shared identity signals ([#75](https://github.com/davidban77/rastreo/issues/75)) ([29453c9](https://github.com/davidban77/rastreo/commit/29453c973b12b327733cb46e86ee86bce9f88984))
* **helm:** Grafana dashboard + PrometheusRule alerts ([#100](https://github.com/davidban77/rastreo/issues/100)) ([2b82869](https://github.com/davidban77/rastreo/commit/2b828698be03a965cdf975caa0bfe8687e1a159c))
* **lab:** Phase 5 — real network validation harness (SR Linux + 3 SoT stacks) ([#118](https://github.com/davidban77/rastreo/issues/118)) ([1ed3884](https://github.com/davidban77/rastreo/commit/1ed38845eb2c4782d73755c91b5bb2c1d4a08135))
* **logging:** --log-format text|json flag on both binaries ([#97](https://github.com/davidban77/rastreo/issues/97)) ([ff358c9](https://github.com/davidban77/rastreo/commit/ff358c9c6a7af07a6d93a7f04e6077f669f901cc))
* **observability:** enrich metric labels + fill dashboard and alert gaps ([#103](https://github.com/davidban77/rastreo/issues/103)) ([eac6ef6](https://github.com/davidban77/rastreo/commit/eac6ef6aed171dc66286726ae76f3c9820c80053))
* **otlp:** opt-in OTLP export for metrics + logs behind `otlp` feature ([#101](https://github.com/davidban77/rastreo/issues/101)) ([af6d5ec](https://github.com/davidban77/rastreo/commit/af6d5ec91884fd201b10bc0f7502b611712f2a0f))
* **phase2-prep:** Classifier stage + IdentityFuser pair_weight iterator ([#87](https://github.com/davidban77/rastreo/issues/87)) ([4355213](https://github.com/davidban77/rastreo/commit/435521335d64817deae5c8a68b651b8a27308115))
* **prober:** add ICMP echo prober behind the icmp feature ([#83](https://github.com/davidban77/rastreo/issues/83)) ([56669c3](https://github.com/davidban77/rastreo/commit/56669c396690cef323162f38816d43db23730d14))
* **prober:** add reverse DNS prober ([#85](https://github.com/davidban77/rastreo/issues/85)) ([f3ded80](https://github.com/davidban77/rastreo/commit/f3ded80aadafd9a30814a038b268703a0f267601))
* **prober:** add SSH prober behind the ssh feature ([#80](https://github.com/davidban77/rastreo/issues/80)) ([5b5e70e](https://github.com/davidban77/rastreo/commit/5b5e70e0b3eaef3f4d19fd78b0549e1394bf6483))
* **prober:** add TLS handshake prober behind the tls feature ([#84](https://github.com/davidban77/rastreo/issues/84)) ([a6c6210](https://github.com/davidban77/rastreo/commit/a6c6210c32bf9cf5a89eb489988f6dc4d60f3400))
* **schema:** render v1 JSON Schemas to docs pages and ship AsyncAPI spec ([#76](https://github.com/davidban77/rastreo/issues/76)) ([c04904e](https://github.com/davidban77/rastreo/commit/c04904e5250a5b301909c543faec5a020b0251d8))
* **schemas:** publish JSON Schemas at davidban77.github.io/rastreo/schemas/ ([#107](https://github.com/davidban77/rastreo/issues/107)) ([3b58f0e](https://github.com/davidban77/rastreo/commit/3b58f0e6a686ae3396f343b3fc81f8972004a380))
* **server:** dual-write records to server-configured sink ([#105](https://github.com/davidban77/rastreo/issues/105)) ([e9e1e2e](https://github.com/davidban77/rastreo/commit/e9e1e2ed3069c561fbab5fa8c819972245bf7c67))
* **server:** real /readyz sink reachability probe ([#104](https://github.com/davidban77/rastreo/issues/104)) ([2f4e8ad](https://github.com/davidban77/rastreo/commit/2f4e8ad0452ca4bf37121f27c441ff3027e2f202))
* **server:** split /health into /healthz + /readyz ([#96](https://github.com/davidban77/rastreo/issues/96)) ([ba6fc45](https://github.com/davidban77/rastreo/commit/ba6fc455b80eb08d4ac928162813b30e4c58dd2f))
* **sink/kafka:** dead-letter queue on primary produce failure ([#98](https://github.com/davidban77/rastreo/issues/98)) ([a2f1284](https://github.com/davidban77/rastreo/commit/a2f1284a0c73840374c3d30cdb08f149193edb6a))
* **sink/nats:** dead-letter queue on publish + ack failure surfaces ([#99](https://github.com/davidban77/rastreo/issues/99)) ([c011112](https://github.com/davidban77/rastreo/commit/c01111232da671ecf9048f03d0ef7437b1333958))
* **sink:** add NATS JetStream sink ([#77](https://github.com/davidban77/rastreo/issues/77)) ([e6cc69d](https://github.com/davidban77/rastreo/commit/e6cc69d6aaed8fd1da51b64fdf9a804ae7bb12d5))


### Bug Fixes

* **schema:** stabilize http.user_agent schema default across release bumps ([#90](https://github.com/davidban77/rastreo/issues/90)) ([e5f46cb](https://github.com/davidban77/rastreo/commit/e5f46cb4b4c70b1a77052774118c370fbeb35789))
* **server:** graceful probe-task shutdown + sink-config-path trim ([#111](https://github.com/davidban77/rastreo/issues/111)) ([b06d52a](https://github.com/davidban77/rastreo/commit/b06d52af3d9e21c1280b0b6b3f4913b764068445))
* **server:** sink_type="unknown" surfaces broken sink config to alerts ([#112](https://github.com/davidban77/rastreo/issues/112)) ([7a0f3b7](https://github.com/davidban77/rastreo/commit/7a0f3b7b54dc8c8d2a5cbef51a12bfa2496949fb))
* **sink/kafka:** probe covers dead-letter partition when configured ([#109](https://github.com/davidban77/rastreo/issues/109)) ([c5dadd9](https://github.com/davidban77/rastreo/commit/c5dadd90978cb6ec54b9d793eeda8d1d106bee04))


### Documentation

* **claude:** refresh rastreo-core module tree + features table ([#82](https://github.com/davidban77/rastreo/issues/82)) ([3fbe847](https://github.com/davidban77/rastreo/commit/3fbe8472ada161496b86f84e3c621200884c5742))


### Miscellaneous

* **ci:** expand dependabot ignore list for coupled deps ([#69](https://github.com/davidban77/rastreo/issues/69)) ([3d2b51a](https://github.com/davidban77/rastreo/commit/3d2b51ad6aa41d7c41a47bde68ac001c4fe36ec2))
* **phase-1-close:** CLI hints + CI matrix + docs freshness ([#86](https://github.com/davidban77/rastreo/issues/86)) ([fa60276](https://github.com/davidban77/rastreo/commit/fa602767ffbad0c232b747a90bdc603f39fc6679))
* **phase-3-close:** docs reconciliation, OTLP config dedup, distroless fix ([#102](https://github.com/davidban77/rastreo/issues/102)) ([7886bfc](https://github.com/davidban77/rastreo/commit/7886bfc7ea332067fe199aac2f3adf985ab004de))


### Refactoring

* **fuser:** rename CorrelationFuser to IdentityFuser ([#78](https://github.com/davidban77/rastreo/issues/78)) ([4834e72](https://github.com/davidban77/rastreo/commit/4834e723c6f248af776ef82cb4f233c0616b24e9))
* **model:** AltIp object for DeviceRecord.alt_ips ([#79](https://github.com/davidban77/rastreo/issues/79)) ([c92863f](https://github.com/davidban77/rastreo/commit/c92863fc05ffc308fda76fab4269391d06de7944))

## [0.5.0](https://github.com/davidban77/rastreo/compare/v0.4.0...v0.5.0) (2026-07-05)


### Features

* **cli:** load scenarios from YAML files via --file ([#64](https://github.com/davidban77/rastreo/issues/64)) ([1835527](https://github.com/davidban77/rastreo/commit/183552744e75020dd6ea32ff6bf3509bf3c02304))


### Documentation

* **readme:** add link to hosted documentation site ([#56](https://github.com/davidban77/rastreo/issues/56)) ([db79d01](https://github.com/davidban77/rastreo/commit/db79d01b17e9edc0c310bfdcfc78a565d37de0fc))


### Miscellaneous

* **ci:** monthly cron to refresh bundled OUI snapshot ([#67](https://github.com/davidban77/rastreo/issues/67)) ([31ce8aa](https://github.com/davidban77/rastreo/commit/31ce8aa18d337b3435d5befdb80964cbefbfe9a3))


### CI/CD

* bump azure/setup-helm from 4 to 5 ([#58](https://github.com/davidban77/rastreo/issues/58)) ([56f735c](https://github.com/davidban77/rastreo/commit/56f735cc4e1c83af5612ee3edf442cda6f0a804d))


### Refactoring

* **cli:** address follow-ups from PR [#64](https://github.com/davidban77/rastreo/issues/64) review ([#65](https://github.com/davidban77/rastreo/issues/65)) ([99e4c32](https://github.com/davidban77/rastreo/commit/99e4c3239e46b72b30cef409565105b71055f15b))
* **fuser:** tighten OUI enrichment internals ([#66](https://github.com/davidban77/rastreo/issues/66)) ([0e0f7aa](https://github.com/davidban77/rastreo/commit/0e0f7aa5cdf38672f51650bbd9b6315eb5854434))

## [0.4.0](https://github.com/davidban77/rastreo/compare/v0.3.0...v0.4.0) (2026-07-04)


### Features

* **fuser:** add OUI vendor enrichment behind oui feature ([#55](https://github.com/davidban77/rastreo/issues/55)) ([ebca82f](https://github.com/davidban77/rastreo/commit/ebca82f105a9a7fd86a87199ee3449e80eec7c5b))
* **prober:** add ARP and NDP link-layer neighbor probers ([#54](https://github.com/davidban77/rastreo/issues/54)) ([cb47293](https://github.com/davidban77/rastreo/commit/cb472937702641603eac3557ac30c4034927aa7a))
* **prober:** add DNS prober against target-as-DNS-server ([#50](https://github.com/davidban77/rastreo/issues/50)) ([3433db0](https://github.com/davidban77/rastreo/commit/3433db0f69d1aa34448d5696484f1f40f532c00c))
* **prober:** add HTTP prober behind the http Cargo feature ([#47](https://github.com/davidban77/rastreo/issues/47)) ([19af93e](https://github.com/davidban77/rastreo/commit/19af93e72062254d4ace847a7ba73c73a51fde18))
* **prober:** add SNMP prober for v1 and v2c behind snmp feature ([#52](https://github.com/davidban77/rastreo/issues/52)) ([f02a4e1](https://github.com/davidban77/rastreo/commit/f02a4e1537b0a453849768c259a945d88938e3fe))
* **prober:** add SNMPv3 with USM authentication and privacy ([#53](https://github.com/davidban77/rastreo/issues/53)) ([56c4ad7](https://github.com/davidban77/rastreo/commit/56c4ad7d167b9edeac852dea021e0fd894635340))
* **prober:** add UDP prober with NTP, SIP, memcached, and STUN protocols ([#51](https://github.com/davidban77/rastreo/issues/51)) ([fa33729](https://github.com/davidban77/rastreo/commit/fa337295e1c6f2829304f870b8b84e47bd62b04c))


### Refactoring

* **prober:** drop Option wrappers on HTTP config, document conventions ([#49](https://github.com/davidban77/rastreo/issues/49)) ([ab1cc85](https://github.com/davidban77/rastreo/commit/ab1cc85629891cdaec3e57f451cb9274eb837cdd))

## [0.3.0](https://github.com/davidban77/rastreo/compare/v0.2.0...v0.3.0) (2026-07-01)


### Features

* **ci:** publish the Helm chart to ghcr.io on tag push ([#45](https://github.com/davidban77/rastreo/issues/45)) ([0853689](https://github.com/davidban77/rastreo/commit/08536894511a219198620014a0dd8ef2c02d97fc))
* **install:** add install.sh curl-pipe installer ([#46](https://github.com/davidban77/rastreo/issues/46)) ([1d458bb](https://github.com/davidban77/rastreo/commit/1d458bb99bbb40d684962e74b2fe5c44cbd4472a))
* **pipeline:** graceful sink flush on SIGINT/SIGTERM ([#42](https://github.com/davidban77/rastreo/issues/42)) ([0666d30](https://github.com/davidban77/rastreo/commit/0666d30df7c8ec5ed74b1b2bdf8b63c431458e8b))
* **server:** expose Prometheus metrics at GET /metrics ([#44](https://github.com/davidban77/rastreo/issues/44)) ([639fbd4](https://github.com/davidban77/rastreo/commit/639fbd43f8bb8d0e34065909853235cada63937f))

## [0.2.0](https://github.com/davidban77/rastreo/compare/v0.1.0...v0.2.0) (2026-06-28)


### Features

* **ci:** add crates.io publish workflow ([#32](https://github.com/davidban77/rastreo/issues/32)) ([f7da1b8](https://github.com/davidban77/rastreo/commit/f7da1b8c8c5655dd71a7ea52171fdcc24510e326))
* **ci:** add live-infra UAT gate against the compose stack ([#33](https://github.com/davidban77/rastreo/issues/33)) ([238a1df](https://github.com/davidban77/rastreo/commit/238a1dfe9536fd787aba58f5fc4f27393dadeb23))
* **ci:** add multi-arch release workflow ([#30](https://github.com/davidban77/rastreo/issues/30)) ([4bb6306](https://github.com/davidban77/rastreo/commit/4bb6306677324ce93895be4c839b3715383cbe79))


### Documentation

* add brand assets, README badges, and docs home hero ([#34](https://github.com/davidban77/rastreo/issues/34)) ([d36cbf7](https://github.com/davidban77/rastreo/commit/d36cbf740eb339d179f6c3c9de937792c8c75ae4))


### Miscellaneous

* add community scaffolding and editorconfig ([#35](https://github.com/davidban77/rastreo/issues/35)) ([a93c92a](https://github.com/davidban77/rastreo/commit/a93c92af9d9a9f416044eff8783e0237528bbc97))


### CI/CD

* bump actions/cache from 5 to 6 ([#38](https://github.com/davidban77/rastreo/issues/38)) ([20753f1](https://github.com/davidban77/rastreo/commit/20753f1216e895c71af7821ea7045f5555e229cf))
* bump actions/checkout from 6 to 7 ([#39](https://github.com/davidban77/rastreo/issues/39)) ([7f1af73](https://github.com/davidban77/rastreo/commit/7f1af7358738d9b51e51772a9cb1a37bd462be65))
* bump actions/upload-artifact from 4 to 7 ([#36](https://github.com/davidban77/rastreo/issues/36)) ([6ff35ab](https://github.com/davidban77/rastreo/commit/6ff35abea545f162e951e015da880a3dd9146fb5))
* bump apache/kafka from 4.2.0 to 4.3.1 ([#37](https://github.com/davidban77/rastreo/issues/37)) ([0a9f652](https://github.com/davidban77/rastreo/commit/0a9f6529791e1b953f89be38530f8e13d67a480f))

## [0.1.0](https://github.com/davidban77/rastreo/compare/v0.0.3...v0.1.0) (2026-06-23)


### Features

* add CLI discover subcommand driving the discovery pipeline ([#19](https://github.com/davidban77/rastreo/issues/19)) ([580a8e6](https://github.com/davidban77/rastreo/commit/580a8e6c8db673707a57508aa10987d636cd5f1a))
* add POST /scans endpoint to rastreo-server ([#21](https://github.com/davidban77/rastreo/issues/21)) ([12553c5](https://github.com/davidban77/rastreo/commit/12553c5a903446695484301405d439d08e4313c2))
* **core:** add Fuser trait with DirectFuser default impl ([#16](https://github.com/davidban77/rastreo/issues/16)) ([0e0d57e](https://github.com/davidban77/rastreo/commit/0e0d57eb48e365825a626a973b52ac025f07419a))
* **core:** add KafkaSink behind the kafka feature ([#18](https://github.com/davidban77/rastreo/issues/18)) ([609d2b4](https://github.com/davidban77/rastreo/commit/609d2b4692c3377f1b8a01753338189749d1764b))
* **core:** add NdjsonEncoder, StdoutSink, and FileSink ([#15](https://github.com/davidban77/rastreo/issues/15)) ([d6fceea](https://github.com/davidban77/rastreo/commit/d6fceea22ea009bd9ad6b365fa41d6e60b5a1ed2))
* **core:** add Scheduler trait with bounded-concurrency probe driver ([#11](https://github.com/davidban77/rastreo/issues/11)) ([d0b0ab5](https://github.com/davidban77/rastreo/commit/d0b0ab56d2f9999bb79407a1342848ca20616246))
* **core:** add TcpConnectProber as first concrete prober + docs/architecture.md ([#13](https://github.com/davidban77/rastreo/issues/13)) ([5c559c2](https://github.com/davidban77/rastreo/commit/5c559c235f7d2338bd2e787174391819f1f3176b))
* **kafka:** introduce KafkaFlushMode (PerRecord or Batched) ([#26](https://github.com/davidban77/rastreo/issues/26)) ([f1b0707](https://github.com/davidban77/rastreo/commit/f1b07072a41e73ef144edc7c096871640dfc2216))


### Bug Fixes

* **core:** validate fuser confidence knobs; derive PartialEq on Signal ([#17](https://github.com/davidban77/rastreo/issues/17)) ([b9e7624](https://github.com/davidban77/rastreo/commit/b9e762494b92dd48d72615327822c830f765021c))
* PR [#19](https://github.com/davidban77/rastreo/issues/19) follow-ups — MemorySink, CLI input validation, zero-records hint ([#20](https://github.com/davidban77/rastreo/issues/20)) ([cdbefd4](https://github.com/davidban77/rastreo/commit/cdbefd42aa59199513e1c4019c1aabb0af841fb4))
* **server:** redact 5xx error response bodies ([#22](https://github.com/davidban77/rastreo/issues/22)) ([12b732c](https://github.com/davidban77/rastreo/commit/12b732cd1a509e8ed8fa9ec2d69ef7bc41fda1cc))


### Documentation

* add CI guard, favicon, and subtle theme polish ([#29](https://github.com/davidban77/rastreo/issues/29)) ([9bfc527](https://github.com/davidban77/rastreo/commit/9bfc527e41459354368b4c1a63ce26bb4bc93431))
* add Get started and Discover content pages ([#25](https://github.com/davidban77/rastreo/issues/25)) ([bdca47e](https://github.com/davidban77/rastreo/commit/bdca47e83379a4cabec54d7e0e0b6acc8bcd378b))
* add Integrate and Deploy content pages ([#27](https://github.com/davidban77/rastreo/issues/27)) ([388ede5](https://github.com/davidban77/rastreo/commit/388ede5c26f79f2a25ef4d420e61ff8bdf1610ce))
* add Reference content pages and populate abbreviations ([#28](https://github.com/davidban77/rastreo/issues/28)) ([a974af5](https://github.com/davidban77/rastreo/commit/a974af55790fa3c9541ccb566ed0e6bb10f7992e))
* add the six-section information architecture ([#24](https://github.com/davidban77/rastreo/issues/24)) ([ea9db86](https://github.com/davidban77/rastreo/commit/ea9db86cdd5e1d4a9e9f19ee2f1b03ca8a79c93c))
* stand up the MkDocs Material site skeleton ([#23](https://github.com/davidban77/rastreo/issues/23)) ([e125a09](https://github.com/davidban77/rastreo/commit/e125a09dae5bd190108bae5d36f93efe82429eea))


### Miscellaneous

* stop tracking docs/architecture.md ([#14](https://github.com/davidban77/rastreo/issues/14)) ([88944ab](https://github.com/davidban77/rastreo/commit/88944ab8271651a327c7d566629f994af73d558d))

## [0.0.3](https://github.com/davidban77/rastreo/compare/v0.0.2...v0.0.3) (2026-06-20)


### Documentation

* backfill Resolver entry to 0.0.2 changelog ([#9](https://github.com/davidban77/rastreo/issues/9)) ([194ad5f](https://github.com/davidban77/rastreo/commit/194ad5f759f84569577de439f513e51c2f0e8ca7))


### CI/CD

* bump actions/checkout from 4 to 7 ([#4](https://github.com/davidban77/rastreo/issues/4)) ([3e71a87](https://github.com/davidban77/rastreo/commit/3e71a87de061fbcddb51ae65bd7d659872d63d30))
* bump apache/kafka from 3.9.0 to 4.2.0 ([#6](https://github.com/davidban77/rastreo/issues/6)) ([d9ba520](https://github.com/davidban77/rastreo/commit/d9ba520466c9d3984a076094e88506b38a6a3f76))
* bump nginx from 1.27-alpine to 1.31-alpine ([#5](https://github.com/davidban77/rastreo/issues/5)) ([a87f1f2](https://github.com/davidban77/rastreo/commit/a87f1f2054bc34bf9fe83a3e056cb5bbe8b9bcd2))

## [0.0.2](https://github.com/davidban77/rastreo/compare/v0.0.1...v0.0.2) (2026-06-20)


### Features

* **core:** add `Resolver` trait with `HickoryResolver` default implementation for CIDR expansion, IP range expansion, and DNS resolution. Configurable per-resolver host limit (default 65,536) caps expansion size. `Target::Cidr` now wraps `ipnet::IpNet` instead of `String`. New `ResolverError` sub-enum under `RastreoError`. MSRV raised to 1.88 to take `hickory-resolver` 0.26.1, which clears two open RUSTSEC advisories on the 0.25.x line. ([#2](https://github.com/davidban77/rastreo/issues/2)) ([21f56d9](https://github.com/davidban77/rastreo/commit/21f56d97e7b95810f23867a6ed1b8c8a5b0fd05b))


### Bug Fixes

* **ci:** drop per-crate package.version paths from release-please ([#7](https://github.com/davidban77/rastreo/issues/7)) ([f9a064b](https://github.com/davidban77/rastreo/commit/f9a064b2d08f3e6f9da6a4a9cd96a7d83e25aaa9))


### CI/CD

* add release-please, commitlint, and dependabot ([#3](https://github.com/davidban77/rastreo/issues/3)) ([1724fba](https://github.com/davidban77/rastreo/commit/1724fba9fa11cb059798b97b238baa7165595486))

## [Unreleased]
