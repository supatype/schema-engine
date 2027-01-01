# Changelog

## [0.21.0](https://github.com/supatype/schema-engine/compare/v0.20.5...v0.21.0) (2027-01-01)


### Features

* make the email schema when a project declares emails ([#225](https://github.com/supatype/schema-engine/issues/225)) ([70eb860](https://github.com/supatype/schema-engine/commit/70eb860932a8904f37d8757ddceb7afe851221b0))

## [0.20.5](https://github.com/supatype/schema-engine/compare/v0.20.4...v0.20.5) (2026-12-31)


### Bug Fixes

* **triggers:** read the role claim for API caller checks ([#222](https://github.com/supatype/schema-engine/issues/222)) ([b955826](https://github.com/supatype/schema-engine/commit/b955826413eee8deecf27223cd452b5561b7bc65))

## [0.20.4](https://github.com/supatype/schema-engine/compare/v0.20.3...v0.20.4) (2026-12-31)


### Bug Fixes

* **versions:** make scheduling give the same answer as publishing ([#219](https://github.com/supatype/schema-engine/issues/219)) ([875523e](https://github.com/supatype/schema-engine/commit/875523ec545f5902af785ea8125e6155f02c8f25))
* **versions:** skip a due schedule when the record's owner or tenant changed ([#221](https://github.com/supatype/schema-engine/issues/221)) ([8ec3111](https://github.com/supatype/schema-engine/commit/8ec31115064521687c88ef8fa7459c1329d0fb0d))

## [0.20.3](https://github.com/supatype/schema-engine/compare/v0.20.2...v0.20.3) (2026-12-29)


### Bug Fixes

* **apply:** set session string handling explicitly ([3b75bec](https://github.com/supatype/schema-engine/commit/3b75bece95dd7a0da33080a667c7b11524517df5))

## [0.20.2](https://github.com/supatype/schema-engine/compare/v0.20.1...v0.20.2) (2026-12-29)


### Bug Fixes

* **security:** block identifier and type SQL injection in schema engine ([#214](https://github.com/supatype/schema-engine/issues/214)) ([a2a302b](https://github.com/supatype/schema-engine/commit/a2a302bb7c6eb1b7827e513a92b9d94a07480bed))
* **tenancy:** enforce tenant policy in can_read row predicate ([#215](https://github.com/supatype/schema-engine/issues/215)) ([c10cd30](https://github.com/supatype/schema-engine/commit/c10cd30238574d21754dbd99659b85df7e2e9dc5))

## [0.20.1](https://github.com/supatype/schema-engine/compare/v0.20.0...v0.20.1) (2026-12-29)


### Bug Fixes

* keep rows published when a push turns drafts on ([#212](https://github.com/supatype/schema-engine/issues/212)) ([7b35c5b](https://github.com/supatype/schema-engine/commit/7b35c5bd4a6069608e8e4f984688849d859b6399))
* preview links read only the current drafts ([#213](https://github.com/supatype/schema-engine/issues/213)) ([861141e](https://github.com/supatype/schema-engine/commit/861141e001ba988bcc50f638bd4b946d5d10ed1e))


### Performance

* **access:** read masked fields with one lookup instead of one per row ([#210](https://github.com/supatype/schema-engine/issues/210)) ([5dfb9e8](https://github.com/supatype/schema-engine/commit/5dfb9e8c70dc9540acd6642ac6443e933f966575))

## [0.20.0](https://github.com/supatype/schema-engine/compare/v0.19.0...v0.20.0) (2026-12-29)


### Features

* ask before a push widens access to an existing table ([#209](https://github.com/supatype/schema-engine/issues/209)) ([9f5e392](https://github.com/supatype/schema-engine/commit/9f5e392420d025f558eab442427e48166425c875))
* **push:** ask before filling existing rows with a placeholder ([#206](https://github.com/supatype/schema-engine/issues/206)) ([5cd1951](https://github.com/supatype/schema-engine/commit/5cd1951fa5c61124f07c90f8f97f650f27d2388c))


### Bug Fixes

* store every localized field as JSONB ([#208](https://github.com/supatype/schema-engine/issues/208)) ([886805e](https://github.com/supatype/schema-engine/commit/886805ef4a01648fc2077a1a4ddc8d74e666bb49))

## [0.19.0](https://github.com/supatype/schema-engine/compare/v0.18.1...v0.19.0) (2026-12-28)


### Features

* **queues:** declare queues in the schema and push them onto pg_topics ([#202](https://github.com/supatype/schema-engine/issues/202)) ([7029b4a](https://github.com/supatype/schema-engine/commit/7029b4a237044421837a631f9b8ceb8a3b9df924))


### Bug Fixes

* definer functions now search temporary objects last. A project gets the updated functions on its next push. ([7029b4a](https://github.com/supatype/schema-engine/commit/7029b4a237044421837a631f9b8ceb8a3b9df924))

## [0.18.1](https://github.com/supatype/schema-engine/compare/v0.18.0...v0.18.1) (2026-12-27)


### Bug Fixes

* **access:** compare the row, not the table searched, in a rule over its own table ([#203](https://github.com/supatype/schema-engine/issues/203)) ([a887471](https://github.com/supatype/schema-engine/commit/a8874710973d7efa00fb40b7f46e83f8b3e75ba4))

## [0.18.0](https://github.com/supatype/schema-engine/compare/v0.17.1...v0.18.0) (2026-12-25)


### Features

* blocks inside rich text, nested blocks, and a CHECK on their shape ([#199](https://github.com/supatype/schema-engine/issues/199)) ([5637c62](https://github.com/supatype/schema-engine/commit/5637c62b4a7e96cb480906076472fbfa507eb166))

## [0.17.1](https://github.com/supatype/schema-engine/compare/v0.17.0...v0.17.1) (2026-12-23)


### Bug Fixes

* **topics:** let a consumer renew its lease with topics.hold ([#198](https://github.com/supatype/schema-engine/issues/198)) ([10d9f28](https://github.com/supatype/schema-engine/commit/10d9f286e2d8f3faa54daf6258fce34a5b71826c))

## [0.17.0](https://github.com/supatype/schema-engine/compare/v0.16.0...v0.17.0) (2026-12-21)


### Features

* **topics:** declare topics in the schema and push them onto pg_topics ([#194](https://github.com/supatype/schema-engine/issues/194)) ([920a81e](https://github.com/supatype/schema-engine/commit/920a81ef3bf82d40437e350d2fa6627efe002e4c))

## [0.16.0](https://github.com/supatype/schema-engine/compare/v0.15.1...v0.16.0) (2026-12-19)


### Features

* tenanted models, isolated by generated row security ([#192](https://github.com/supatype/schema-engine/issues/192)) ([8194803](https://github.com/supatype/schema-engine/commit/8194803a8e7356acaceb8923ed7f4f376c576059))

## [0.15.1](https://github.com/supatype/schema-engine/compare/v0.15.0...v0.15.1) (2026-12-17)


### Bug Fixes

* **pg18:** accept restrict_violation (23001) for ON DELETE RESTRICT ([2aacd69](https://github.com/supatype/schema-engine/commit/2aacd69cea659f39df20193b85bf3e4208c772a9))

## [0.15.0](https://github.com/supatype/schema-engine/compare/v0.14.2...v0.15.0) (2026-12-13)


### Features

* **push:** approve destructive items by key and refuse when the newest migration moved ([#188](https://github.com/supatype/schema-engine/issues/188)) ([a90fd12](https://github.com/supatype/schema-engine/commit/a90fd12d485d9912eb4d3ace855e8e33094b4a9f))
* write rules and aggregate versions ([#187](https://github.com/supatype/schema-engine/issues/187)) ([a5c9d91](https://github.com/supatype/schema-engine/commit/a5c9d91fe74e66f50f046a321ae2cfe95eb53034))

## [0.14.2](https://github.com/supatype/schema-engine/compare/v0.14.1...v0.14.2) (2026-12-10)


### Bug Fixes

* **rls:** read a claim as the column's type when a rule compares it with a typed column ([#185](https://github.com/supatype/schema-engine/issues/185)) ([751eb09](https://github.com/supatype/schema-engine/commit/751eb09ac40063d4b6ae4aa91aa1be085401b9c9))

## [0.14.1](https://github.com/supatype/schema-engine/compare/v0.14.0...v0.14.1) (2026-12-10)


### Bug Fixes

* **generate:** type a one-field link column as its target's key is ([#183](https://github.com/supatype/schema-engine/issues/183)) ([926d486](https://github.com/supatype/schema-engine/commit/926d4868ea9c8f2cd3b8b14061ed16dfd8c7abc9))

## [0.14.0](https://github.com/supatype/schema-engine/compare/v0.13.0...v0.14.0) (2026-12-10)


### Features

* drafts and publishing for a model with a composite primary key ([#180](https://github.com/supatype/schema-engine/issues/180)) ([47c2200](https://github.com/supatype/schema-engine/commit/47c2200d169b6f192b0452946df5b5218350913f))
* emit supatype.increment, adding to a number in one step ([#176](https://github.com/supatype/schema-engine/issues/176)) ([1d78efd](https://github.com/supatype/schema-engine/commit/1d78efdc3d7df6d197390e4fa18fb56a2b25db8c))
* relations to a model with a composite primary key ([#179](https://github.com/supatype/schema-engine/issues/179)) ([40778d4](https://github.com/supatype/schema-engine/commit/40778d41345d199d8cf81cafa8dd3b59573a5975))
* **rls:** MemberOf, a membership rule declared once on the members model ([#173](https://github.com/supatype/schema-engine/issues/173)) ([7a5cb0a](https://github.com/supatype/schema-engine/commit/7a5cb0aceeee26845e22918ccc7a1e78b36ffdec))
* **state:** add remove_user_studio_membership so the auth login role can delete a user ([#178](https://github.com/supatype/schema-engine/issues/178)) ([6851260](https://github.com/supatype/schema-engine/commit/6851260fdaa4557c21b9b39033f09d4b063a7a5f))


### Bug Fixes

* give a model with several key fields one primary key over all of them ([#177](https://github.com/supatype/schema-engine/issues/177)) ([3290635](https://github.com/supatype/schema-engine/commit/3290635ad2e16010b5c82d38b1cf98c9d9485c2f))

## [0.13.0](https://github.com/supatype/schema-engine/compare/v0.12.0...v0.13.0) (2026-12-02)


### Features

* leave service_role its remote calls, and undo the revoke with a rollback ([608d621](https://github.com/supatype/schema-engine/commit/608d621147222a717c3ee95ca012b6fd144b4178))
* own SQL tools as functions in supatype_mcp, and hide remote calls while any exist ([71e7b09](https://github.com/supatype/schema-engine/commit/71e7b09a1cbab8f3adc2bb14a775b144025742f0))
* SQL tools for the app MCP as functions the engine owns ([946d71c](https://github.com/supatype/schema-engine/commit/946d71c468a124cc1e17574d76a534124622443b))


### Bug Fixes

* close more ways out of the database, and check every tool on every push ([79220b4](https://github.com/supatype/schema-engine/commit/79220b4ad810541eb53ce3603124c0fdf7780e38))
* keep the revoke's SQL clear of hand-quoted placeholders ([784bb71](https://github.com/supatype/schema-engine/commit/784bb71ade1e172168f3455c04f0c7e7fffe874a))
* leave foreign servers and foreign tables open to the signed-in roles ([ac0dfd7](https://github.com/supatype/schema-engine/commit/ac0dfd7dd6407b0743e81ada5f061828d425e48d))

## [0.12.0](https://github.com/supatype/schema-engine/compare/v0.11.2...v0.12.0) (2026-11-28)


### Features

* enforce Studio's protected columns and fix typed primary keys in the database ([a31acae](https://github.com/supatype/schema-engine/commit/a31acae957faccda77c55841adbcfb7e1e51f508))
* **keys:** fix a typed key for every writer and refuse new typed-key models ([bd61dd4](https://github.com/supatype/schema-engine/commit/bd61dd4aec9dae94b398651517608d0f2c0adbc5))
* **triggers:** enforce Studio's protected columns with a per-model trigger ([114a92d](https://github.com/supatype/schema-engine/commit/114a92d367011706e7c6ba7fbad74f7caec15552))


### Bug Fixes

* **push:** tell an existing project how to pass the typed-key refusal ([024d93d](https://github.com/supatype/schema-engine/commit/024d93da3a2521a3341df364a5a19606b13fe10a))
* **seed:** type a blocks column as its block union in the seed builder ([6689d2a](https://github.com/supatype/schema-engine/commit/6689d2a1f1917f8bb9397febe3f8ad9b9f2410ef))
* **seed:** type blocks and rich text in the seed builder as the Row types do ([2dd696c](https://github.com/supatype/schema-engine/commit/2dd696c26fb249c6c9b3ad5e8f97fe0b93fd3ffb))
* **seed:** type rich text in the seed builder as the Lexical type the Row types use ([f258154](https://github.com/supatype/schema-engine/commit/f25815477cc13599806a7e26e93e295c57b66a6f))


### Refactors

* **guards:** share the guard refusal and key column walk, tell Studio the key kind ([b583d55](https://github.com/supatype/schema-engine/commit/b583d5546fd282422f7f2f2e429fc8b7fc88338c))

## [0.11.2](https://github.com/supatype/schema-engine/compare/v0.11.1...v0.11.2) (2026-11-25)


### Bug Fixes

* **differ:** stop warning about the realtime mode when no channels are declared ([bee0de4](https://github.com/supatype/schema-engine/commit/bee0de4358104fbdc1182abdcc993fc2b7e08a18))
* say why an insert with no signed-in user fails on an owner column ([e01e891](https://github.com/supatype/schema-engine/commit/e01e891f59c234135c5ef7f5e9c54c44af03ebfd))

## [0.11.1](https://github.com/supatype/schema-engine/compare/v0.11.0...v0.11.1) (2026-11-25)


### Bug Fixes

* **differ:** derive the array element udt for any element type ([1b538f9](https://github.com/supatype/schema-engine/commit/1b538f9c26c64a76358cc4ab3695f56a10336f93))
* **sdk,openapi:** type bigint and numeric array elements as the single values are ([3c98d3d](https://github.com/supatype/schema-engine/commit/3c98d3de648ed1549674f4617403fc79da236c9b))
* **sdk:** give PHP array columns a PHPDoc element type ([7fa5528](https://github.com/supatype/schema-engine/commit/7fa552802f17db23ccd5a9cee59082726430f99e))
* **studio-config:** report hasHooks on each model so the record editor shows its custom logic notice ([ad61bf1](https://github.com/supatype/schema-engine/commit/ad61bf131268bcd51ef727fa7be98edf0641eb6b))
* **types:** type bigint arrays as bigint[] and numeric arrays as string[] ([824aba5](https://github.com/supatype/schema-engine/commit/824aba5a59b339813b531c9e785322d895b70a91))

## [0.11.0](https://github.com/supatype/schema-engine/compare/v0.10.1...v0.11.0) (2026-11-17)


### Features

* **realtime:** compile private channel declarations to access functions, an outbox and realtime_send ([45abc7b](https://github.com/supatype/schema-engine/commit/45abc7b02f4e1b9caae1c84ea296beed2290f879))
* **storage:** Folder operand, claim-only bucket rules, refuse bucket rules that render FALSE ([55814e9](https://github.com/supatype/schema-engine/commit/55814e911711ab0255345c321e480e3ca3a03b66))
* **storage:** warn when a bucket inherits a model rule that cannot render on storage.objects ([5e5df62](https://github.com/supatype/schema-engine/commit/5e5df62e78056a8030c92b8d6418d7c43a0fa13c))
* Supatype 0.9.3 engine changes: private realtime channels, storage folder rules, security fixes ([d6b81e0](https://github.com/supatype/schema-engine/commit/d6b81e071faf0d9cff1684e430a498e1ddbe5323))


### Bug Fixes

* **access:** a many-to-many link is written by the model that declares the relation ([ae704f6](https://github.com/supatype/schema-engine/commit/ae704f6d57de864b333b7c1ec7079402d4aa18a8))
* **parser:** refuse channel Event and Payload rules on a bucket ([d0b77f5](https://github.com/supatype/schema-engine/commit/d0b77f5e4bc80d4645d960906d23f96eaaf241b3))
* **push:** skip auth helpers the pushing role does not own ([3e12bec](https://github.com/supatype/schema-engine/commit/3e12bec5abf45d0937868c36d44063ea5aee47a5))
* **realtime:** delete outbox rows with a trigger so direct inserts never accumulate ([685400c](https://github.com/supatype/schema-engine/commit/685400c9c1d9e021507b7200bd4f5f18b1bd2e00))
* **realtime:** judge each channel operation in its own privilege guard ([d8e8d6e](https://github.com/supatype/schema-engine/commit/d8e8d6e1d4e941f5e9a7e190dd233fd8e18d5c58))
* **realtime:** outbox policies read the caller once per query ([bdb46d1](https://github.com/supatype/schema-engine/commit/bdb46d17d65b3445fc45a1a1e9e477caaeac1fac))
* **security:** draft and version helper functions and the studio audit trigger are no longer executable by PUBLIC ([13c2700](https://github.com/supatype/schema-engine/commit/13c2700120fb775162bdac3925cb0103be7f87af))
* **seed:** compare inline values structurally so the plan still builds for wasm ([06b1e25](https://github.com/supatype/schema-engine/commit/06b1e25e3ff0eed9f21f19d7a2747409b9988afa))
* **seed:** stop batching rows that differ in an inline expression; warn on uncorrelated Exists in write rules; report effective access ([d958199](https://github.com/supatype/schema-engine/commit/d95819913b416bb3fe3076991865e4441cd1508e))
* **storage:** a bucket's inherited model rule that names a column denies instead of failing the push ([527255d](https://github.com/supatype/schema-engine/commit/527255dd996a0527c894047fd7c55af1834f5672))

## [0.10.1](https://github.com/supatype/schema-engine/compare/v0.10.0...v0.10.1) (2026-11-11)


### Bug Fixes

* **seed:** write array columns, keep lists as lists, and type plain where ([4c8fadc](https://github.com/supatype/schema-engine/commit/4c8fadcd36260579ca08a416e0d3bd30d50aa8af))
* **seed:** write array columns, keep lists as lists, and type plain where ([db8c715](https://github.com/supatype/schema-engine/commit/db8c715d4be716982a5374bd314db68cf2658b82))

## [0.10.0](https://github.com/supatype/schema-engine/compare/v0.9.0...v0.10.0) (2026-11-08)


### Features

* **diff,push:** carry each API role's access, links included, in the plan and push answer ([2a19e98](https://github.com/supatype/schema-engine/commit/2a19e988e8c950b78ec37969bed1eb7bff7d9fb0))


### Bug Fixes

* **push:** a required column with its own default is added with that default alone ([97cd8ee](https://github.com/supatype/schema-engine/commit/97cd8ee663fd3d501e46e1ecb648effcd978168d))
* **push:** a required column with its own default is added with that default alone ([3d2f380](https://github.com/supatype/schema-engine/commit/3d2f38019f519ef9420e12957f683c798c0bf9ac))
* **rls:** compare a claim with a boolean or number literal as that JSON type ([2f2e021](https://github.com/supatype/schema-engine/commit/2f2e02197d1dad4f9344b2b333c22cad8a59b023))

## [0.9.0](https://github.com/supatype/schema-engine/compare/v0.8.0...v0.9.0) (2026-11-04)


### Features

* **hooks:** skip after-hooks for seed writes and push data migrations ([8aa5e15](https://github.com/supatype/schema-engine/commit/8aa5e15f90812c5ae3dcb3fb6dc182354fb22312))
* **hooks:** skip after-hooks for seed writes and push data migrations ([5054fc0](https://github.com/supatype/schema-engine/commit/5054fc0fe50927112d89fbc32212caad792fe2ac))


### Bug Fixes

* **engine:** carry Default&lt;&gt; on JSON and other non-scalar columns ([83a9614](https://github.com/supatype/schema-engine/commit/83a9614d46a530ae7bedfc3c1514595ee9539da1))
* **grants:** grant anon what a Rows membership lets it reach ([75232b7](https://github.com/supatype/schema-engine/commit/75232b7d68cf0cb0c84ec89d1d8cfcaee81041fe))
* JSON defaults, anon access through Rows rules, and looping access rules ([8b3fccb](https://github.com/supatype/schema-engine/commit/8b3fccb7d39dc699767fad48a607edb637fbca00))
* **push:** refuse access rules that read each other in a loop ([d398f5a](https://github.com/supatype/schema-engine/commit/d398f5a21f2bc07fd80d85e0632ade0c8f692cc8))

## [0.8.0](https://github.com/supatype/schema-engine/compare/v0.7.0...v0.8.0) (2026-11-02)


### ⚠ BREAKING CHANGES

* **storage:** a push no longer resets an existing bucket's visibility, MIME list, size limit or S3 policy unless the schema names it. Removing accessMode, or a limit, from the schema leaves the live bucket as it is; set the value explicitly to change it.

### Bug Fixes

* **doctor:** make the missing Studio object hint SQL that pg_safeupdate accepts ([0b7fe25](https://github.com/supatype/schema-engine/commit/0b7fe25cc0b539e54403aed4136cec976bffb0b2))
* **engine:** write log colour only to a terminal ([e5a4152](https://github.com/supatype/schema-engine/commit/e5a4152a6f6b945e0f69289b3542b7af2ab92a14))
* **push:** begin a writer on Postgres servers that cannot check their client ([b533cf6](https://github.com/supatype/schema-engine/commit/b533cf6531cc9081be4e50bc7f164aa189be71d4))
* **push:** begin a writer on Postgres servers that cannot check their client ([6388678](https://github.com/supatype/schema-engine/commit/6388678004625462479c87f86b6395982dcf4690))
* **push:** hold the engine's lock through the pauses between a writer's attempts ([aa97e5a](https://github.com/supatype/schema-engine/commit/aa97e5ac85f777addc95856797f9b36563ee3f45))
* **storage:** keep runtime bucket settings the schema does not name, and give every row a mode ([db08330](https://github.com/supatype/schema-engine/commit/db0833068cb1cac1dbebebfa897057a0635e9e8c))


### Performance

* **push:** ask once per pool whether the server can check its client ([8fb9667](https://github.com/supatype/schema-engine/commit/8fb96670208977ba26e98d31d34ea8c7cbd87c32))


### Refactors

* **push:** let the writer's own statement absorb a refused client check ([94e07c7](https://github.com/supatype/schema-engine/commit/94e07c77e93418bfda1bfa8e2d7a5d0588cb9f7d))
* **storage:** read a bucket's declared visibility from its own fields ([0de9ecc](https://github.com/supatype/schema-engine/commit/0de9ecc9d4589688fa0ca11ab58afbc647c98103))


### Chores

* release the next engine as 0.8.0 ([8af3cde](https://github.com/supatype/schema-engine/commit/8af3cdef31adc4a9e88117e96e2be0c667394292))

## [0.7.0](https://github.com/supatype/schema-engine/compare/v0.6.0...v0.7.0) (2026-10-26)


### Features

* **admin:** pick a meaningful default list order for models without timestamps ([3666d47](https://github.com/supatype/schema-engine/commit/3666d47f0a8cbbfc77e19ba26ffa6fccb5377b33))
* **admin:** send a geopoint widget for WGS 84 point fields ([1198eda](https://github.com/supatype/schema-engine/commit/1198eda36952da51bedc07933661e2febfed3b25))
* **admin:** send each model's primary key columns to Studio ([736e28f](https://github.com/supatype/schema-engine/commit/736e28f4c117d5da8a2087b3584681c333ab72ca))
* **adopt:** --reclaim hands a released object back ([28416ea](https://github.com/supatype/schema-engine/commit/28416eab9070d08c7cad099321ac877ea20ed832))
* **adopt:** --reclaim hands a released object back ([2e066da](https://github.com/supatype/schema-engine/commit/2e066daf24c15ae7a7cb67ca4eb15bfe31d39b2c))
* **adopt:** write ledger rows instead of comment stamps, and add --release ([4e70e77](https://github.com/supatype/schema-engine/commit/4e70e77ff1b38ae078408585782bc878187c509b))
* **adopt:** write ledger rows instead of comment stamps, and add --release ([70e9758](https://github.com/supatype/schema-engine/commit/70e97582be67fed340e884542a6b131b21948a69))
* **capabilities:** advertise identity_columns ([1242fd1](https://github.com/supatype/schema-engine/commit/1242fd1b161fc30f2881596b9fe5fce67f45c24e))
* **cli:** print the engine_busy refusal on stdout ([d4d8f0f](https://github.com/supatype/schema-engine/commit/d4d8f0fb25393fe448d1b8f67a587b605f2a151e))
* **desired:** attribute every statement of a push to the object it creates ([2040542](https://github.com/supatype/schema-engine/commit/2040542a00a7176839ca2faaaafced71d877d6e3))
* **desired:** what a push creates, as one list ([d363351](https://github.com/supatype/schema-engine/commit/d363351643227d3885da9f0191e63df2eb9d0dcf))
* **desired:** what a push creates, as one list (plan Phase 2b, D6) ([6d11f00](https://github.com/supatype/schema-engine/commit/6d11f00f29ece4389b63397fd644567a4e85dd1f))
* **differ:** retire the enum type differ ([06fe03a](https://github.com/supatype/schema-engine/commit/06fe03a56993313118a76cd7d8a160df30154408))
* **doctor:** --rebaseline records drift as the new baseline ([1f34203](https://github.com/supatype/schema-engine/commit/1f34203cfdc4e4f19fb0fb188d3acae4e1aef4dc))
* **doctor:** --rebaseline records drift as the new baseline ([6932c34](https://github.com/supatype/schema-engine/commit/6932c34453301849ac851225b5245488377d48d8))
* **doctor:** read what the schema expects from the desired set ([72cb741](https://github.com/supatype/schema-engine/commit/72cb74139be486b37f070b4c7bb55212b1a7ecee))
* **doctor:** report the reconcile for every kind the ledger owns ([68ad7eb](https://github.com/supatype/schema-engine/commit/68ad7ebbf489adb72db6ed1cde8eef22201acce9))
* **doctor:** report the reconcile for every kind the ledger owns ([00b523b](https://github.com/supatype/schema-engine/commit/00b523b36f112e97279fa7a1dae35dd545ca58b2))
* **engine:** AutoIncrement is an identity by default that a serial satisfies ([3b19237](https://github.com/supatype/schema-engine/commit/3b19237f38a66afd85f19632ba79817ad29a99d5))
* **engine:** create _supatype.studio_identity_links for Studio on Cloud ([7de5249](https://github.com/supatype/schema-engine/commit/7de5249a5a1335591ca3913eccf2549f91f1812a))
* **engine:** identity and generated columns ([da0a99b](https://github.com/supatype/schema-engine/commit/da0a99b3129149cf1a274d53f159f7607123a36c))
* **engine:** push audit trail, rename journal, owner relation rules and plain schema names ([46d5c4c](https://github.com/supatype/schema-engine/commit/46d5c4c2ff10a78287ea1acf1a3605a3fe84f74b))
* **engine:** report the ownership features it supports ([9209357](https://github.com/supatype/schema-engine/commit/920935774f63512371f7a8ffc993421dfb0f0932))
* **engine:** set REPLICA IDENTITY FULL on every model table and record it ([1e9892b](https://github.com/supatype/schema-engine/commit/1e9892b2fa427638c33d261bd440229ddae9fe33))
* **generator:** name every inline constraint, with the name Postgres chose ([b774d9e](https://github.com/supatype/schema-engine/commit/b774d9e116f6e5f24db2e03c3b0e536576f3d6d2))
* **generator:** name every inline constraint, with the name Postgres chose (plan Phase 2a) ([a750c49](https://github.com/supatype/schema-engine/commit/a750c497c60738ec979c56d050e8f2f15fe3affc))
* **introspect:** a fingerprint and a stored definition for every object ([c508f5a](https://github.com/supatype/schema-engine/commit/c508f5a78d831a14635dc52fde9aed8430cd58f8))
* **introspect:** a fingerprint and a stored definition for every object (plan Phase 1c, D5) ([a77cab5](https://github.com/supatype/schema-engine/commit/a77cab5a11bc9fde7a30d3ae832047fbd6d5cf97))
* **introspector:** read the engine's own tables and key functions by their argument types ([69ac128](https://github.com/supatype/schema-engine/commit/69ac128efd8aa6ae2f8e8154be14c0df201dc563))
* **introspect:** read every constraint, and the indexes that were invisible ([1302583](https://github.com/supatype/schema-engine/commit/13025834be935ff1548f99345ef4dede0321b5ae))
* **introspect:** read every constraint, and the indexes that were invisible (plan Phase 1a) ([d08a474](https://github.com/supatype/schema-engine/commit/d08a474ecd2ddd07e4e90aaee9d7c6a3fa5a4e7f))
* **introspect:** read the kinds the engine creates and never read back ([7efa5e4](https://github.com/supatype/schema-engine/commit/7efa5e45d83cbc4efe91de187b357f11e0f6d5ea))
* **introspect:** read the kinds the engine creates and never read back (plan Phase 1b) ([813f223](https://github.com/supatype/schema-engine/commit/813f223c08c820e0d979f09ce8bf9e814966649e))
* **ledger:** check constraints move onto the ledger ([8b32bd7](https://github.com/supatype/schema-engine/commit/8b32bd7be2663a73fc68748093f7189ca564c811))
* **ledger:** columns are recorded on the ledger and only owned ones are dropped ([29e7f1f](https://github.com/supatype/schema-engine/commit/29e7f1f782d817ca14085168f0ac718449c11603))
* **ledger:** foreign keys move onto the ledger ([395bec8](https://github.com/supatype/schema-engine/commit/395bec884b8b47a562a2662d7e5d8820bf1388e2))
* **ledger:** grants move onto the ledger as the exact privilege set ([7dcad59](https://github.com/supatype/schema-engine/commit/7dcad590af810f3dcb9988c3b51102a279a9cb96))
* **ledger:** indexes move onto the ledger ([7e45f0d](https://github.com/supatype/schema-engine/commit/7e45f0dd3d2db54d5fa749f759f8cac332783d1e))
* **ledger:** policies move onto the ledger, storage.objects included ([c702c80](https://github.com/supatype/schema-engine/commit/c702c8092e2bffc3be4294eeed40f15b98c97c70))
* **ledger:** primary keys, the engine's schemas and serial sequences move onto the ledger ([cbe719b](https://github.com/supatype/schema-engine/commit/cbe719b62d6e9d70685d6023bf00bae796017dac))
* **ledger:** row-level security enablement moves onto the ledger ([d02bf3b](https://github.com/supatype/schema-engine/commit/d02bf3b3f6028eb69d5859ec0dd550506ae228ed))
* **ledger:** security labels move onto the ledger ([e2ac02a](https://github.com/supatype/schema-engine/commit/e2ac02a2574c8f2919c66420ffc89e3b10636372))
* **ledger:** tables and unique constraints move onto the ledger ([5bb0728](https://github.com/supatype/schema-engine/commit/5bb07286df78023952b0faed504693eda27e74f8))
* **ledger:** tables and unique constraints move onto the ledger ([6778f01](https://github.com/supatype/schema-engine/commit/6778f01ad24085a3925d2cd1d73fe16234a0f0f9))
* **ledger:** the managed-object ledger and the reconcile, pure and unwired ([db9a66e](https://github.com/supatype/schema-engine/commit/db9a66eb227f7a2019e78ba9f041acf190c2ecd1))
* **ledger:** the versions layer, the affordance functions and the cron jobs move onto the ledger ([6bc2e67](https://github.com/supatype/schema-engine/commit/6bc2e672f0f93c77644488f7c3a3d6299aac6e91))
* **ledger:** triggers and their _platform functions move onto the ledger ([f7d82fe](https://github.com/supatype/schema-engine/commit/f7d82fe902e10f3b52d7dc886943e63afb1cc643))
* **ledger:** views and the remaining helper functions move onto the ledger ([972d1f4](https://github.com/supatype/schema-engine/commit/972d1f4ec22c4cb641c33f1633ae1854607e6776))
* **licence:** license the engine under BUSL-1.1 and drop the licence-key tiers ([f382b15](https://github.com/supatype/schema-engine/commit/f382b15ffa379a3c347143e7137743ff82a79fd5))
* **migration:** one Migration for migrate, push and history ([11548ad](https://github.com/supatype/schema-engine/commit/11548ad7d9e2c764545757ac6e95e33125372536))
* **names:** name model constraints for what they check ([89e33ba](https://github.com/supatype/schema-engine/commit/89e33badb280cc3212bcb3ebc6599709ceccce51))
* **owner:** default an owner auth user id to the caller when create pins it ([4a49477](https://github.com/supatype/schema-engine/commit/4a4947780baf393d3cedac928f49af32c9ff1a09))
* **owner:** opt-in foreign key from an auth user id to auth.users ([fa8052c](https://github.com/supatype/schema-engine/commit/fa8052cade9500fd449ea2b36e75d639e1a995db))
* Phase 6, retire the stamp writers ([b289f9f](https://github.com/supatype/schema-engine/commit/b289f9f44f6c2be7490cce279bd304ffd1ccf83b))
* Phase 6, retire the stamp writers ([fa1ebb9](https://github.com/supatype/schema-engine/commit/fa1ebb9377fcbe8e29845a017a7d885b0f6b6c3e))
* **push:** access changed outside Supatype is put back only with consent ([506e89e](https://github.com/supatype/schema-engine/commit/506e89e6fa44282ebb37e90f0216536b4209745f))
* **push:** move block entries still in the flat shape to { type, data } ([baef76e](https://github.com/supatype/schema-engine/commit/baef76e02ce05b171da78b7cfe829a6995104520))
* **push:** one project per database, and the cost of a full read ([c75a736](https://github.com/supatype/schema-engine/commit/c75a7367ebaf23c7aee8d7766fc1241e4540d527))
* **push:** one project per database, and the cost of a full read (plan Phase 1d) ([7267a93](https://github.com/supatype/schema-engine/commit/7267a937d0d94d64dcf307690e3212391dbbdc49))
* **push:** record a push refused before it applied anything as a refused migration ([fed1741](https://github.com/supatype/schema-engine/commit/fed1741de1c2954083637a3f61369e6868880e2a))
* **rls:** a Studio editor's create may set the fields masked from them ([a95d3e7](https://github.com/supatype/schema-engine/commit/a95d3e7ef6ceb28db636a17857364d7f9852b463))
* **rls:** let Studio edit managed tables without widening field masking ([fd02295](https://github.com/supatype/schema-engine/commit/fd02295f4da25830b7b9a8ea844f1ec36da1ce96))
* **seed:** resolve a $ref to any column of an earlier row, not only its id ([b16bf04](https://github.com/supatype/schema-engine/commit/b16bf04bb9e5ff2000b0558729dcc60e52b8e831))
* **server:** answer a busy engine with 409 and reason engine_busy ([4f6cfcb](https://github.com/supatype/schema-engine/commit/4f6cfcb088f9dbe4ba347ac4bf52bd210ac79a3f))
* **studio-members:** record who changed a membership, and mark the first push's seed ([1f9f8b0](https://github.com/supatype/schema-engine/commit/1f9f8b08de1c8b026c8fb131c89d380f5344d285))
* **versions:** create a record of a drafts model as its first draft ([6e9bc2a](https://github.com/supatype/schema-engine/commit/6e9bc2a60aafd42949c8981bad5065a2e585c2b8))
* **versions:** create several draft records in one call, all or none ([4326367](https://github.com/supatype/schema-engine/commit/4326367c9adc2b277d539a00e8a2491dd2dd4e8b))


### Bug Fixes

* **access:** derive a junction's access from its ends' rows ([db6a29e](https://github.com/supatype/schema-engine/commit/db6a29e65751f1eeb704e2c892317a429165f45d))
* address the review of the ownership/ledger stack ([#41](https://github.com/supatype/schema-engine/issues/41)–[#80](https://github.com/supatype/schema-engine/issues/80)) ([7cae4aa](https://github.com/supatype/schema-engine/commit/7cae4aab0614851f74eb50ef3d188942dbabd781))
* **admin:** list a record's key, then the first two fields that read in a cell ([52e8951](https://github.com/supatype/schema-engine/commit/52e8951871fbff75dc05e47bc9095b85b5f249aa))
* **adopt:** bootstrap before checking the project schema, on every path ([851f1a6](https://github.com/supatype/schema-engine/commit/851f1a64ac16766b78114cfaab8a75eb26bdc2d9))
* **adopt:** bootstrap before checking the project schema, on every path ([dc79160](https://github.com/supatype/schema-engine/commit/dc79160508d0ec5de01925b7cfaf936eb370c01c))
* **adopt:** let the binary adopt no conflict with --adopt-none ([da0d565](https://github.com/supatype/schema-engine/commit/da0d56594ac52ba994fd8496a1f96512396b3f34))
* **adopt:** record a reclaimed object as found, adopt only what was previewed ([d8f2fc2](https://github.com/supatype/schema-engine/commit/d8f2fc2b11f5b5d629ec22b9d779e2fc28ef5ebc))
* **adopt:** say what a release or reclaim did, and leave released columns ([73c7825](https://github.com/supatype/schema-engine/commit/73c7825669031debe1585b53325e9289fd696ed7))
* **attribution:** do not read a GRANT's object-type keyword as its table ([37c6559](https://github.com/supatype/schema-engine/commit/37c6559eadfbb4c67704fb6b6bacc6a24f571094))
* **catalog:** give an identity column's sequence its owner ([0b4aa72](https://github.com/supatype/schema-engine/commit/0b4aa72b0f3031ae31d299d2a0633cdb89763f2a))
* **catalog:** leave an extension's column grants out ([4439c46](https://github.com/supatype/schema-engine/commit/4439c4639bdf2badfce8f665781a46397a017679))
* **catalog:** read a procedure without failing the catalog read ([5d3ab3c](https://github.com/supatype/schema-engine/commit/5d3ab3c883a9a4b6ffcc5cf538d656c1b558268b))
* **cron:** unschedule only this database's jobs ([29602bc](https://github.com/supatype/schema-engine/commit/29602bca4c7b806edee01789bca40bef7b3af838))
* **desired:** predict a function's SET, STRICT, PARALLEL, cost and rows ([ae42e57](https://github.com/supatype/schema-engine/commit/ae42e57a32b9ca78a7e12fc7e3a3ca9fa3331a40))
* **differ:** a serial column is never nullable ([ad2afcb](https://github.com/supatype/schema-engine/commit/ad2afcb49478061590cdf7dd7bba1bd0da7e25c7))
* **differ:** add an option column the table lacks ([de7d4d1](https://github.com/supatype/schema-engine/commit/de7d4d1489750eb416eba8886f091136a376e36c))
* **differ:** converge column defaults on existing tables ([b599516](https://github.com/supatype/schema-engine/commit/b59951695ac7988c7dc09e7758b55ded58f19506))
* **differ:** do not report a policy the reconcile drops as hand-written ([cf18a65](https://github.com/supatype/schema-engine/commit/cf18a659995367f63860ff2e4965279bd6339558))
* **differ:** never rename from a column recorded as adopted ([efbe9eb](https://github.com/supatype/schema-engine/commit/efbe9eb745493b88abba5eb5760f1d288498e11f))
* **differ:** removing an identity or a generation expression needs --force ([13330ce](https://github.com/supatype/schema-engine/commit/13330ce78e827a67abefb488b6f73bd9485a70ef))
* **differ:** rename only a column that is ours ([72ad138](https://github.com/supatype/schema-engine/commit/72ad138ba1b49eeb9399d1bdfc6432e4f81c67be))
* **doctor:** claim an older engine's objects; treat its hand edits as drift ([a308356](https://github.com/supatype/schema-engine/commit/a308356afb6d8b883ea78208e4c41dc1c2e1c61d))
* **doctor:** rebaseline drift on access only with --overwrite-drift, under the push lock ([ba9f331](https://github.com/supatype/schema-engine/commit/ba9f331a16d0b647c5f85e2e9f56f764aed935af))
* **doctor:** rename the rebaseline consent to accept-access-drift ([dca04bc](https://github.com/supatype/schema-engine/commit/dca04bc4a96595f5c8919bb26c327230fec0e1e7))
* **doctor:** report what a push would replace without a record of it ([901178c](https://github.com/supatype/schema-engine/commit/901178c51a6aa3d88f072f3c043a9ee2061e236a))
* **doctor:** say a dropped policy comes back only after asking ([31f54c0](https://github.com/supatype/schema-engine/commit/31f54c084a0510d2a71886998eb90c26fcc7d059))
* **drift:** treat a hand edit to a tier 2 rule set helper as access drift ([5520e27](https://github.com/supatype/schema-engine/commit/5520e275be94f9a9f4c9e1b2eb0fa8ee1dcc8f03))
* **engine:** a migrate file applied by hand records what the push would ([14a5c67](https://github.com/supatype/schema-engine/commit/14a5c67ee5511d55503f455695e64129887e6054))
* **engine:** a new auto-increment column takes its table's numbering style ([f642abd](https://github.com/supatype/schema-engine/commit/f642abde358d784156e007654a63565e81c50d3b))
* **engine:** accept a UUID field as an owner and check every Owner rule ([8f86e23](https://github.com/supatype/schema-engine/commit/8f86e23747cfd6356883ec893d6ab9624e0f1810))
* **engine:** apply only declared renames, never guess them (F1, F3) ([7765194](https://github.com/supatype/schema-engine/commit/7765194159d90aef45b16cf4c26a11725aebce84))
* **engine:** assert the project in every command, inside the lock where it writes ([5843529](https://github.com/supatype/schema-engine/commit/58435290954f07365d3d06b0c8d168a80cf90230))
* **engine:** bound every writer's transaction so a lost client frees the engine's locks ([b61e997](https://github.com/supatype/schema-engine/commit/b61e9976b39e3975a1db23f1f000e379ccb8f4a7))
* **engine:** compare access objects before taking them over, and fail closed when an upgrade cannot ([71d4411](https://github.com/supatype/schema-engine/commit/71d4411a660d155ebbee55a763ff2787985a9b51))
* **engine:** generated rules read the JWT through readers the auth server cannot replace ([3cc9db3](https://github.com/supatype/schema-engine/commit/3cc9db36abc459ecba6030d1d6bc68c5aa97528b))
* **engine:** give the tier 2 api views their foreign keys so GraphQL offers relations (F64) ([8ca9364](https://github.com/supatype/schema-engine/commit/8ca9364756596769db92b199a7c53d0fb4dc106d))
* **engine:** hand what a push makes to the database's owner ([a8795ee](https://github.com/supatype/schema-engine/commit/a8795ee9ed927fb756fa93cdd29f0f93f07c735f))
* **engine:** honour a relation's onUpdate on its foreign key ([87dbdff](https://github.com/supatype/schema-engine/commit/87dbdffde4cbe52c9e4f02199b7811a8d79fe573))
* **engine:** install extensions in the extensions schema and move them out of public ([86b0b18](https://github.com/supatype/schema-engine/commit/86b0b18a7985f8a390e551997a7a3eafcde4e694))
* **engine:** keep a restored trigger's enabled state ([33de0aa](https://github.com/supatype/schema-engine/commit/33de0aa81c148bd2661529f82ed57e97112b915c))
* **engine:** keep keys, indexes and triggers through renames, rewordings and upgrades ([0afdc2e](https://github.com/supatype/schema-engine/commit/0afdc2ef8324fc396e2ceea66ae6b06a9b2d5d36))
* **engine:** look up pg_cron jobs by cron.database_name, not current_database() ([c4f7355](https://github.com/supatype/schema-engine/commit/c4f73550924538c981c108eb5cffe53d73d47a47))
* **engine:** match Studio members by platform_user_id as well as user_id (H2-1) ([e51b346](https://github.com/supatype/schema-engine/commit/e51b346e0b2b83635aa17b4d3661e2f0659e7d8a))
* **engine:** name pgvector's operator class on hnsw indexes, cosine by default ([af815ea](https://github.com/supatype/schema-engine/commit/af815ea5eeed907a7d6ef7bfe6a0fb30d5607ada))
* **engine:** no needless table locks, short lock waits everywhere, stable refusal reasons, one view owner per database ([4984d0b](https://github.com/supatype/schema-engine/commit/4984d0bb8d01f566437b34bbfc713ddc5493091e))
* **engine:** plain migrate takes no lock an application waits on (IN-A) ([02d1b04](https://github.com/supatype/schema-engine/commit/02d1b0441d78d5f24c81df96ec1dc9529e19edf2))
* **engine:** push without holding the application behind a lock (IN-C) ([6d1ddba](https://github.com/supatype/schema-engine/commit/6d1ddba000e3ef47c855e5eb7be5785919c8cd19))
* **engine:** quote every name and role the engine writes into SQL ([50768a8](https://github.com/supatype/schema-engine/commit/50768a85527a9b034c27950c3cd46da86fe8ef9a))
* **engine:** refuse a reused migration name, and record a failure without overwriting ([de7d483](https://github.com/supatype/schema-engine/commit/de7d48301aed4650b01fdae6755fcbfa9fdfe97f))
* **engine:** refuse a rollback that would drop a released column with its table ([56f23d3](https://github.com/supatype/schema-engine/commit/56f23d3e9a654a5dc410e431fdfee5563f47e169))
* **engine:** report a pre-release version from every build but a release (F24) ([09f966d](https://github.com/supatype/schema-engine/commit/09f966d2d9b683bb78e64c29c557c5209a64f79e))
* **engine:** restore everything a recreated column's dependents were, or refuse first ([59d8d17](https://github.com/supatype/schema-engine/commit/59d8d17df62fa481d87f9dd6e0ab314504d1b304))
* **engine:** run every statement of a rollback on its locked transaction ([bb7e32c](https://github.com/supatype/schema-engine/commit/bb7e32c420a57c54bbd62f6c7636d83adc189853))
* **engine:** serve the API through tier 2's views as tier 1 serves it ([750d55c](https://github.com/supatype/schema-engine/commit/750d55c46e08e2951f40c7840e383feab34a69f5))
* **engine:** stop every push locking storage.objects and storage.buckets ([e3c9d8f](https://github.com/supatype/schema-engine/commit/e3c9d8f2d4c77b892b2c3edf83074c4d78398aa5))
* **engine:** take the engine lock before the bootstrap, and refuse concurrent writers at once ([5b6db1e](https://github.com/supatype/schema-engine/commit/5b6db1e42aa03f244ca08251fac512c8269bdccf))
* **field_views:** judge tier 2 INSERT write rules against the stored row ([9794e66](https://github.com/supatype/schema-engine/commit/9794e662c30f78f11a03fa53b871ef76d3caf1fc))
* **field-views:** an app caller's insert through a view is judged by the field rules again ([d2aefd2](https://github.com/supatype/schema-engine/commit/d2aefd22cc90632adafa784bb11ba6b0ec291089))
* **fingerprint:** compare a foreign key's ON UPDATE, MATCH and deferral ([1266497](https://github.com/supatype/schema-engine/commit/126649733160b6a411eeff1d230605bd1aea0552))
* **fingerprint:** fingerprint a foreign key with its schema and whole definition ([6220c4f](https://github.com/supatype/schema-engine/commit/6220c4fb5f16f9d77db925104a629596a128e5bd))
* **fingerprint:** fingerprint an index's key options and predict every index part ([542fab7](https://github.com/supatype/schema-engine/commit/542fab7017ae7b7bd05d730fcaf37bcfea217e82))
* **fingerprint:** fingerprint and restore a function with all its properties ([feec40c](https://github.com/supatype/schema-engine/commit/feec40c30e5724d23da1128bd84b1ffe253f7b2d))
* **fingerprint:** keep a part with a line break on its one definition line ([5ede9cd](https://github.com/supatype/schema-engine/commit/5ede9cd8de072febbbcf462cf60afe51a0ffac53))
* **fingerprint:** keep whitespace inside quoted text when normalising SQL ([ebf2cbf](https://github.com/supatype/schema-engine/commit/ebf2cbf200d7585fac693d917c0c245560d90054))
* **generate:** keep JSON&lt;T&gt;'s T and describe the keys between tables ([f610aaa](https://github.com/supatype/schema-engine/commit/f610aaa0c767bd9fe331a071ca17dedfc1dd75e2))
* **generate:** type a block's fields as columns and declare their aliases ([c6a80bd](https://github.com/supatype/schema-engine/commit/c6a80bdfc4ed500b9238923d54718a77d3057690))
* **generator:** dollar-quote generated bodies with a tag their content cannot close ([fa97d85](https://github.com/supatype/schema-engine/commit/fa97d85b1ba08df0458cadaec118cf71537f74bf))
* **generator:** escape a quote in an enum value ([db4c88a](https://github.com/supatype/schema-engine/commit/db4c88a01f538ee151c187ff81e1ad9886f4ae2d))
* **generator:** no backfill default when adding an identity or generated column ([5389857](https://github.com/supatype/schema-engine/commit/53898573f2574d22d7224ea534296101f31fa83a))
* **grants,diff:** treat row-dependent write rules as writable on INSERT ([446d254](https://github.com/supatype/schema-engine/commit/446d2543aabb88d5704a0c8acea9a77b1c06cd6a))
* **grants:** flag a column added outside Supatype that a narrowed grant leaves out, and grant it once adopted ([dbee41a](https://github.com/supatype/schema-engine/commit/dbee41a0587d4410f59642fa91e9bde40e84f767))
* **grants:** name the declared columns in a narrowed write grant ([1641a2a](https://github.com/supatype/schema-engine/commit/1641a2aeee6c15d6c6ba12240c1ca6637fb56514))
* **graphql:** name each end of a relation as the schema does ([df17030](https://github.com/supatype/schema-engine/commit/df170301e9843278e3d7c181db5b92a8cf9e1193))
* **history:** record a legacy project schema, and guard rollback by it ([1c863ed](https://github.com/supatype/schema-engine/commit/1c863ed6ff761efd3c2a36ccf6d83c248e236f00))
* **identity:** key an array argument and a modified type as both sides spell them ([365cff9](https://github.com/supatype/schema-engine/commit/365cff915bdddbb8e87fe49ad8fc16daf48eb19c))
* **introspect:** a deterministic order for policies, RLS tables and trigger events ([1152600](https://github.com/supatype/schema-engine/commit/115260022737a31c81e04562a8e51d3925b299c0))
* **introspect:** read everything a fingerprint hashes under one search_path ([06dddb4](https://github.com/supatype/schema-engine/commit/06dddb4cffc912a194025dd6b122f59ac4a60914))
* **junctions:** one lowercase junction per many-to-many, whichever side declares it ([e0e9a5f](https://github.com/supatype/schema-engine/commit/e0e9a5f1b9a963b2bf2eb93b78d18dd9599a4acd))
* **ledger:** ask before a replacement overwrites access changed by hand ([912d743](https://github.com/supatype/schema-engine/commit/912d74354c87a32ce806953538ea42c8b5cd0fe8))
* **ledger:** strip only COMMENT ON statements from the intended SQL ([49fe3a6](https://github.com/supatype/schema-engine/commit/49fe3a62527bc2f8261fa2677a6d17fa9ceb2af4))
* **licence:** store THIRD-PARTY-NOTICES byte for byte as cargo-about writes it ([a059f98](https://github.com/supatype/schema-engine/commit/a059f98704bb42beb645304253a0583f71c36fd2))
* **migrate:** a migration file's rollback section raises when the data cannot come back ([ac6c58f](https://github.com/supatype/schema-engine/commit/ac6c58f3304b2fdac0c14a184652926e1c0324ab))
* **migrate:** carry the storage layer in the migration, and refuse colliding buckets everywhere ([546afe2](https://github.com/supatype/schema-engine/commit/546afe20b504f5e899dce6103c55571e582a0ec9))
* **migrate:** JSON to blocks makes one block per object and keeps [] empty ([63ba33e](https://github.com/supatype/schema-engine/commit/63ba33ed38744af9ffab17f4e1a12e586b348b68))
* **migrate:** plan a database no push has touched ([d46becc](https://github.com/supatype/schema-engine/commit/d46becce15d495faba552b0c634f826afe6db9f6))
* **migration:** drop a renamed table's affordance functions before the rename ([e6f4b93](https://github.com/supatype/schema-engine/commit/e6f4b933e0b5f584abf4ec03a1082b02539b07bc))
* **migration:** drop a renamed table's row-type functions before the rename ([3a1efaf](https://github.com/supatype/schema-engine/commit/3a1efaf8d214c282c9836d9d5b3fb1537ae53698))
* **names:** choose clash digits in name order, not declaration order ([ac0f72b](https://github.com/supatype/schema-engine/commit/ac0f72bcc7dd3e02920b6871ed5327628453ef21))
* **naming:** choose every generated name as Postgres would, once per schema ([9e97356](https://github.com/supatype/schema-engine/commit/9e97356f79158a6cd98e37350113a562eff570de))
* **naming:** constraint names schema-wide, and every generated function and trigger fitted ([090571f](https://github.com/supatype/schema-engine/commit/090571f31953c589808d45cd4d2f3508d41f7b7d))
* **parser:** refuse two sources that name the same table ([81601a7](https://github.com/supatype/schema-engine/commit/81601a7cf54cd8a037f47fad024670499f2fcdaa))
* **probe:** a probe the database cannot run proves nothing, it does not fail ([97ffad5](https://github.com/supatype/schema-engine/commit/97ffad5c4cf97035d3c26a91a59a13d12041fb97))
* **push:** change a column's type around what reads it ([647d58b](https://github.com/supatype/schema-engine/commit/647d58bfbe53962f60aae7b527c3edef2931b01f))
* **push:** compare an older engine's grants with what it made ([58ad1bb](https://github.com/supatype/schema-engine/commit/58ad1bb5ae4eb54c32a2bb7c4785de8f0d06d294))
* **push:** count every operation's inline checks as created by the parent ([a85c22f](https://github.com/supatype/schema-engine/commit/a85c22f6ef0bf8f127e3cd2031921475a4840b95))
* **push:** key a function on a reserved-word type the way the catalog does ([e3f3a6a](https://github.com/supatype/schema-engine/commit/e3f3a6a445b5843e6971262c1f356a2714d2d842))
* **push:** key functions by the names Postgres stores ([5913be6](https://github.com/supatype/schema-engine/commit/5913be687fad0275abf62613224869aa577c53cf))
* **push:** look a renamed table's columns up under its recorded name ([2697c8e](https://github.com/supatype/schema-engine/commit/2697c8e9f06c4889134d7d6a10da2355eae619e9))
* **push:** make a generated column again under tier-2 masking ([89188be](https://github.com/supatype/schema-engine/commit/89188be65d2caed3d004c20560e7642b6d796d4b))
* **push:** name columns past 63 bytes as Postgres keeps them ([542a245](https://github.com/supatype/schema-engine/commit/542a245f50aa4c9429fcd880bcb8ae5d130a63a8))
* **push:** name tables past 63 bytes as Postgres keeps them ([577ee3f](https://github.com/supatype/schema-engine/commit/577ee3f6d6efa3d38e0aad87f6178f35346699af))
* **push:** never drop a column released with adopt --release ([58df0aa](https://github.com/supatype/schema-engine/commit/58df0aaca94fa2e641bab8ff0f929da01fc3a9ac))
* **push:** record a serial's sequence under the name Postgres gave it ([bdeb7ca](https://github.com/supatype/schema-engine/commit/bdeb7ca08c192df19b04ea9489eaf6f7ece1266a))
* **push:** record an upgraded database's column the schema drops ([7d04a90](https://github.com/supatype/schema-engine/commit/7d04a908e2afbcad988461287bcabe12f510450f))
* **push:** refuse a plan whose reconcile inputs moved before the apply ([7e92e7a](https://github.com/supatype/schema-engine/commit/7e92e7a00af6110fec4d2a413fcd7478794455d8))
* **push:** refuse while another push, adopt or rebaseline holds the engine lock ([029bb25](https://github.com/supatype/schema-engine/commit/029bb25b83bedcb5d815813853e195ab69cb6a13))
* **push:** suggest the adopt command the CLI accepts ([9f8071e](https://github.com/supatype/schema-engine/commit/9f8071eadf6e65794da0eef23af2f7ba32306539))
* **push:** take the engine lock for rollback and the up-to-date push ([9bc4802](https://github.com/supatype/schema-engine/commit/9bc480204de75ff599b2e73434d2198164064236))
* **reconcile:** a released row elsewhere does not make a unique ours ([538fd8c](https://github.com/supatype/schema-engine/commit/538fd8cafa928aebeb7449b1b9559e7d657571a0))
* **reconcile:** an older engine's objects are ours by the names it gives them ([6c7890c](https://github.com/supatype/schema-engine/commit/6c7890c95a8ae4554d7e7e6e0d41f6aed906a3fd))
* **reconcile:** drop and make again an index its parent script creates ([233b1c3](https://github.com/supatype/schema-engine/commit/233b1c3c5d3e1a7247f32ae135d5c76216dc3075))
* **reconcile:** match a unique constraint by its columns until it has a row ([0810b2f](https://github.com/supatype/schema-engine/commit/0810b2fa166e4c7429646a1c73bade711839ee52))
* **reconcile:** refuse a user's unique on our columns until it is adopted ([d4687a1](https://github.com/supatype/schema-engine/commit/d4687a1d2664abe8a7f2d47525db3d3c6e41a13e))
* **reconcile:** take off a table-level label under our provider instead of panicking ([e617a13](https://github.com/supatype/schema-engine/commit/e617a1337dc0b1891066f464ffaa4ab0f10d0824))
* **rls:** grant the can_* predicates to the API roles instead of PUBLIC ([c6c087d](https://github.com/supatype/schema-engine/commit/c6c087d99f02da7d4aa4c0f88a254eee4220b9b3))
* **rls:** schema-qualify the related table an owner-through-relation rule reads ([603c37f](https://github.com/supatype/schema-engine/commit/603c37f9a833bae4941d9b47016d2c6665e26d10))
* **rollback:** give a stamped constraint taken over by rename its name back with its stamp ([b621ea2](https://github.com/supatype/schema-engine/commit/b621ea261c7a78a40680100be552f14a92a9c881))
* **rollback:** leave objects released or recorded again since the push ([0904c8a](https://github.com/supatype/schema-engine/commit/0904c8a3236f33cc1b0beed4e6a3a2f0eed30e0c))
* **rollback:** put the ledger back with the objects ([72c6df1](https://github.com/supatype/schema-engine/commit/72c6df103af1f1056b0d1766105a5d1a2d535b07))
* **rollback:** put the ledger back with the objects ([1dde5bf](https://github.com/supatype/schema-engine/commit/1dde5bfb9613c800e956ba572a16ecd6106dc80a))
* **rollback:** refuse up front to undo a migration that dropped data ([b29cdea](https://github.com/supatype/schema-engine/commit/b29cdeae811af6988ffe738cc47a937f6c966508))
* **rollback:** restore a taken-over stamp, and only the rows the push wrote ([c38861a](https://github.com/supatype/schema-engine/commit/c38861a8febf3ae4e9216820b19a8a73f46a7bf7))
* **rollback:** run an older engine's sql_down inside the rollback's transaction ([47938a9](https://github.com/supatype/schema-engine/commit/47938a97fe2686a2c343f177a874255d83003670))
* **seed:** add children nested in an upsert only when no matching child exists ([7844545](https://github.com/supatype/schema-engine/commit/784454540f6a2a38771c99c64fb75b4ee1fc7c73))
* **seed:** bind a raw statement's params and run it in position ([ca93c7f](https://github.com/supatype/schema-engine/commit/ca93c7ff821a7d8023cd5a544e0221153912cc54))
* **seed:** write prose into a rich text column ([ac4a420](https://github.com/supatype/schema-engine/commit/ac4a420ff2b719d4c0de6a9b77055135a6bc42b9))
* **state:** cascade a deleted project user to their Studio membership ([1d155cb](https://github.com/supatype/schema-engine/commit/1d155cb6124626180b6f0d2293f48ab956e212e0))
* **studio-members:** seed Studio membership once per database, by its own record ([651534a](https://github.com/supatype/schema-engine/commit/651534ac987800148ea993fea0e7dc6bcdef0819))
* **studio:** gate the Studio statistics functions and dashboard_views on Studio membership ([e31db11](https://github.com/supatype/schema-engine/commit/e31db11c85461cd6a6ff89e4571cb95f9797c9d1))
* **triggers:** fill an empty slug from its source on update, not only on insert ([cd406c7](https://github.com/supatype/schema-engine/commit/cd406c76855f56f4977f4bce23bffc94ff467d82))
* **triggers:** name a model's _platform function as Postgres stores it ([8e2c66a](https://github.com/supatype/schema-engine/commit/8e2c66a1ba5265942297c0e672ad8b80f7372ec3))
* **versions:** an API editor can create a record their read rule hides ([d6bb46c](https://github.com/supatype/schema-engine/commit/d6bb46c55f6dfa52f3c40195acf44a147f851aa0))
* **versions:** every record of a drafts model has a version 1 ([2abbd01](https://github.com/supatype/schema-engine/commit/2abbd01cb2d2f6011d4a831462ef51ad2d6a070a))
* **versions:** publish leaves a GENERATED ALWAYS identity column alone ([e4b7e2a](https://github.com/supatype/schema-engine/commit/e4b7e2acde68ba6a4157a35eb748c1a40dd9839f))
* **versions:** show other people's drafts only to a Studio request ([227f30c](https://github.com/supatype/schema-engine/commit/227f30c32c2652624ad806ffc01f93580b57affa))
* **versions:** show other people's drafts only to a Studio request ([b6c578a](https://github.com/supatype/schema-engine/commit/b6c578acd02771c9748d29691e809a8d8d7f4f1b))
* **wasm:** keep the differ gated off the wasm build ([78b2ea9](https://github.com/supatype/schema-engine/commit/78b2ea9adaa12a9043ea93a552205e8dfaf8514e))


### Performance

* **field-views:** read other tables for a field rule once per statement, not once per row ([12329ba](https://github.com/supatype/schema-engine/commit/12329ba74d7102c7355599120c4ee32dc8aca1da))


### Refactors

* **introspect:** one index type, and the schema a foreign key points at ([b01762d](https://github.com/supatype/schema-engine/commit/b01762d6f41734ae78502fc79b2ad4020a9e5753))
* **introspector:** one object key, a closed type rule, one list of engine schemas ([daa7937](https://github.com/supatype/schema-engine/commit/daa7937e371e1b6f99518a39f78899423abd56d9))
* **ledger:** one drop renderer per key, one key-column binder ([68ee7a4](https://github.com/supatype/schema-engine/commit/68ee7a4da32dbeab1e7fb3d3eac50c17ce25a900))
* one read of the database for push, doctor, adopt and rebaseline ([5f41875](https://github.com/supatype/schema-engine/commit/5f418757379ec11dd15c1a7fddebd74390b31b82))
* **push:** one planner for push, doctor, adopt and the post-push check ([b860302](https://github.com/supatype/schema-engine/commit/b86030237efee5d4aaf13ab00cca2ca28b7815b5))
* **push:** one planner for push, doctor, adopt and the post-push check ([5a8668c](https://github.com/supatype/schema-engine/commit/5a8668c04cc56909748564cd3ef744f3ce907b1f))
* **push:** one push orchestrator for the CLI, the server and the tests ([11b6b36](https://github.com/supatype/schema-engine/commit/11b6b361c6c3f9b1190a0e6dd728ba0d998194cf))

## [0.6.0](https://github.com/supatype/schema-engine/compare/v0.5.0...v0.6.0) (2026-10-02)


### Features

* **admin:** carry a model's label overrides into admin-config.json ([3b56e5c](https://github.com/supatype/schema-engine/commit/3b56e5c95aebe1ac4f91ea11cd23e4ee5bbd7d7b))
* **admin:** carry a model's label overrides into admin-config.json ([7d65c59](https://github.com/supatype/schema-engine/commit/7d65c59e995ddc4a2498c38b5d8429bc3f028c40))

## [0.5.0](https://github.com/supatype/schema-engine/compare/v0.4.2...v0.5.0) (2026-10-01)


### Features

* **push:** report the schema's warnings in the push result ([8b0a9c6](https://github.com/supatype/schema-engine/commit/8b0a9c6fd65ca5b33e97e53e93059dcff3d90d74))
* **storage:** bucket rules as four operations, refused when left out ([dd0673b](https://github.com/supatype/schema-engine/commit/dd0673be2a3047d7bbf7650b15e4568ec2ce6304))


### Bug Fixes

* **generate:** set a relation to a model the seed builder has no type for by its key ([0bc4885](https://github.com/supatype/schema-engine/commit/0bc4885e83adbb2f7644da41ba196c9b7c26772d))
* **push,adopt:** read the database live, and refuse unmanaged tables by name ([687bade](https://github.com/supatype/schema-engine/commit/687badeae0d9873ff95dcb311b63c33762b43461))
* **push,adopt:** read the database live, and refuse unmanaged tables by name ([20e33a3](https://github.com/supatype/schema-engine/commit/20e33a30aa287bd71e6a2e846b42cd8dd851f22c)), closes [#86](https://github.com/supatype/schema-engine/issues/86) [#87](https://github.com/supatype/schema-engine/issues/87)
* **storage:** sweep stale policies with no buckets, refuse colliding names, warn on unreadable changes ([85b67e5](https://github.com/supatype/schema-engine/commit/85b67e5cc8de75b4c0b785be86eb2e5369ed3dbf))

## [0.4.2](https://github.com/supatype/schema-engine/compare/v0.4.1...v0.4.2) (2026-09-30)


### Bug Fixes

* **generate:** widen a localised rich text column inside the locale map ([c3c3040](https://github.com/supatype/schema-engine/commit/c3c30409d75f33fa1893784dfe15e84989b77c19))
* **generate:** widen a localised rich text column inside the locale map ([63c1c49](https://github.com/supatype/schema-engine/commit/63c1c49a9e21c14cb253b8cbe0d5f80a4c6bea4a))

## [0.4.1](https://github.com/supatype/schema-engine/compare/v0.4.0...v0.4.1) (2026-09-29)


### Bug Fixes

* **schema:** normalise a localised rich text column one locale at a time ([9d07513](https://github.com/supatype/schema-engine/commit/9d07513e907cbdf368cef0bff10c7833622816f7))
* **schema:** normalise a localised rich text column one locale at a time ([37fe388](https://github.com/supatype/schema-engine/commit/37fe3885a409028817029971d55e3b9d0523bef6))

## [0.4.0](https://github.com/supatype/schema-engine/compare/v0.3.3...v0.4.0) (2026-09-29)


### Features

* **access:** compose time operands with After and Before ([b75f925](https://github.com/supatype/schema-engine/commit/b75f9256b3ccdc2b08191cc9534b4a7f2ce27cea))
* **generate:** a rich text column reads as a document and writes as prose ([29ebd0f](https://github.com/supatype/schema-engine/commit/29ebd0fc6e559e1851d7ee21a010f48642c54405))
* **generate:** a rich text column reads as a document and writes as prose ([084d4ca](https://github.com/supatype/schema-engine/commit/084d4cab6e1ce349360072565c426b035b2d0863))
* **schema:** keep a rich text column holding a document ([ddf7880](https://github.com/supatype/schema-engine/commit/ddf78805e8942e984ce6acb97192edcbb8f1a29c))
* **seed:** generate a typed builder and apply a seed document ([f4d98db](https://github.com/supatype/schema-engine/commit/f4d98dbd8ce178e26ed7b872a8238a81ee107695))
* **seed:** record what has been seeded in _supatype.seeds ([7018a00](https://github.com/supatype/schema-engine/commit/7018a0069bfc28e99523e56b77d2910c49527cea))
* **seed:** the seed IR, its validator, planner and executor ([d10c54b](https://github.com/supatype/schema-engine/commit/d10c54bd1f0ce7f9006a2ded26ba8814ad31e56c))


### Bug Fixes

* **differ:** compare interval literals by value, and add After/Before ([0c33940](https://github.com/supatype/schema-engine/commit/0c33940b7de2c4b1eee35c847b9c66918c4480cd))
* **differ:** compare interval literals by value, not by spelling ([8ebd91d](https://github.com/supatype/schema-engine/commit/8ebd91d565db3d1ae99c397901450efc37180e29))
* **seed:** box the failure so the error fits in an async frame ([1bd1779](https://github.com/supatype/schema-engine/commit/1bd1779977df3b829023e1c31f44288b6e4dd1f6))
* **seed:** make nested writes and connect reach the database ([59b122e](https://github.com/supatype/schema-engine/commit/59b122e0c41fd30a6ea77ff87d7a92370ccc738d))
* the shared expression produced invalid SQL ([ddf7880](https://github.com/supatype/schema-engine/commit/ddf78805e8942e984ce6acb97192edcbb8f1a29c))

## [0.3.3](https://github.com/supatype/schema-engine/compare/v0.3.2...v0.3.3) (2026-09-27)


### Bug Fixes

* **differ:** stop proposing changes that are already applied ([de6b2df](https://github.com/supatype/schema-engine/commit/de6b2df4d3d1dfcbac1ff0ae93813aaf776acd04))
* **generator:** describe the column, not an approximation of it ([c823f3a](https://github.com/supatype/schema-engine/commit/c823f3a8d059c67cc25ff6725499a530fd200960))
* **storage:** grant the caller roles the select the policies need ([b73ef3b](https://github.com/supatype/schema-engine/commit/b73ef3bc2e78f496c882ffd92a71a287e078ac61))
