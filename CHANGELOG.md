# Changelog

## [0.1.2](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/compare/v0.1.1...v0.1.2) (2026-12-12)


### Bug Fixes

* **deps:** build with Go 1.27.5 for GO-2026-7052/7051/7038 ([#53](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/53)) ([9775ce3](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/9775ce399b7cac08c5010e871a8e5212f4ae39d9))
* reserve token capacity, preserve rotation recovery and isolate release scans ([#57](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/57)) ([a07cf02](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/a07cf028cd3eb592c94d6e99fbfdc603c129752d))

## [0.1.1](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/compare/v0.1.0...v0.1.1) (2026-12-06)


### Bug Fixes

* **build:** document the linux/arm64/v8 index entry ([#36](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/36)) ([89ec736](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/89ec7363a3c7a115a6499f7ec3704d04ca7c75f6))

## 0.1.0 (2026-12-06)


### ⚠ BREAKING CHANGES

* reject unknown request fields with HTTP 400 on write paths ([#22](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/22))
* port engine to OpenBao SDK v2, rename module, add NOTICE ([#15](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/15))

### Features

* add info and Prometheus metrics endpoints ([#24](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/24)) ([d6b1bef](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/d6b1bef0846c54c31cad1a79d18753eecb7d7388))
* obao- token names, 429 wait cap and periodic tidy of expired tokens ([#23](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/23)) ([16e26f0](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/16e26f0d1b91c16dd752013ad4c20b63e2b1cb1f))
* port engine to OpenBao SDK v2, rename module, add NOTICE ([#15](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/15)) ([82b90a7](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/82b90a751b7e0cb3e6a4938ddcd8140470b43ae4))
* reject unknown request fields with HTTP 400 on write paths ([#22](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/22)) ([7f9752a](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/7f9752a0283d8315a3652c95afe5d41905570e46))


### Bug Fixes

* **deps:** update module github.com/prometheus/common to v0.74.0 ([#26](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/26)) ([9f6cdc5](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/9f6cdc505165ca5e20e4213eac30f67bb99083ae))
* forward credential minting from standbys to the active node ([#17](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/issues/17)) ([ab67f03](https://github.com/rknightion/openbao-plugin-secrets-cloudflare/commit/ab67f030dfedc52a0e85ac13c6b47d9579195efd))
