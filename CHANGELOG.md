# Changelog

## [0.5.0](https://github.com/BeamFoundry/rays-web-security/compare/v0.4.0...v0.5.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* **rememberme:** Existing Remember-Me cookies signed while the secret key was overwritten with "remember-me" will be invalidated after upgrading for applications that configure a custom key.
* **core,chain:** `SecurityFilterChain` embeds `core.Component`, adds `HasHttpSecurity(serverName string) (bool, lang.Error)`, and `Initialize(serverName string, app SecurityAppHandler)` now returns `lang.Error`.

### Features

* **core,chain:** add multi-web-framework SecurityEngine support and server validation ([c4e359c](https://github.com/BeamFoundry/rays-web-security/commit/c4e359c819afb079662b56210ac05693b25b5dd0))


### Bug Fixes

* **chain,config,core:** harden cached security context, Next() state, and policy immutability ([411a36b](https://github.com/BeamFoundry/rays-web-security/commit/411a36b7629cc9879346cda23a70b98174d66872))
* **chain,config,core:** keep anonymous token per-request, unexport enum tables, and use mktemp in Makefile ([d434266](https://github.com/BeamFoundry/rays-web-security/commit/d4342669381dca839365bb7d0444b290607c6317))
* **chain,makefile:** guard empty filter list in authorizationFilter and harden benchmark recipes ([41ed3c1](https://github.com/BeamFoundry/rays-web-security/commit/41ed3c1488896b5f928f8a456074aa809e1022ab))
* **chain,makefile:** key cached HttpSecurity by server name and harden benchmark file handling ([22cd76b](https://github.com/BeamFoundry/rays-web-security/commit/22cd76b68b6a0fe6496a44ae6ce8437eab2fbcca))
* **chain:** prioritize qualified server policies over bare aliases during merge ([5f8487b](https://github.com/BeamFoundry/rays-web-security/commit/5f8487bd2b95d573857f5a67eece9a22ff4eb375))
* **makefile:** reject directory BENCH_OUT in clean target ([74fc423](https://github.com/BeamFoundry/rays-web-security/commit/74fc423ab9e051c5d0fa5a93c665e92587c61d2f))
* **rememberme:** preserve caller-provided secret key in TokenBasedRememberMeService.New ([651d6d5](https://github.com/BeamFoundry/rays-web-security/commit/651d6d534be223ed6f77ab2b30a108cf4d02a364)), closes [#31](https://github.com/BeamFoundry/rays-web-security/issues/31)


### Performance Improvements

* **chain,config,core,manager:** eliminate request hot-path allocations and add benchmarks ([10f62a7](https://github.com/BeamFoundry/rays-web-security/commit/10f62a70fa32f708cbe1746562c011bd9f7918c7))

## [0.4.0](https://github.com/BeamFoundry/rays-web-security/compare/v0.3.1...v0.4.0) (2026-12-03)


### Miscellaneous Chores

* **release:** prepare version v0.4.0 ([f7aaf86](https://github.com/BeamFoundry/rays-web-security/commit/f7aaf86df721f13b2724a195a8412a073533a046))
* **release:** prepare version v0.4.0-rc.1 ([5adc1c5](https://github.com/BeamFoundry/rays-web-security/commit/5adc1c58a2005c713c70c8105ab2e94f7ebbf451))

## [0.4.0-rc.1](https://github.com/BeamFoundry/rays-web-security/compare/v0.3.1...v0.4.0-rc.1) (2026-12-01)


### Miscellaneous Chores

* **release:** prepare version v0.4.0-rc.1 ([5adc1c5](https://github.com/BeamFoundry/rays-web-security/commit/5adc1c58a2005c713c70c8105ab2e94f7ebbf451))
