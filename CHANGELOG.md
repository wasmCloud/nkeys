# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.0](https://github.com/wasmCloud/nkeys/compare/v0.5.0...v0.6.0) - 2026-11-30

### Fixed

- [**breaking**] reject unknown names in KeyPairType::from_str
- [**breaking**] return Result from KeyPair::new instead of panicking on curve keys
- reject seeds with an unknown key type in KeyPair::from_seed
- reject small-order public keys in KeyPair::from_public_key
- [**breaking**] reject curve keys in KeyPair

### Other

- note that KeyPair rejects curve keys; fix XKey seed type error
- add RFC 8032 known-answer test for every Ed25519 key type
- only run the release test gate when a version is unpublished

## [0.5.0](https://github.com/wasmCloud/nkeys/compare/v0.4.5...v0.5.0) - 2026-11-30

### Fixed

- strict signature verification, VerifyError kind, and zeroize seeds
- build for wasm32-unknown-unknown without JavaScript

### Other

- mint the release PR token with octo-sts instead of a stored app key
- call Build from release-plz and remove tag-triggered release
- release with release-plz, gated on tests
- *(deps)* bump zizmorcore/zizmor-action
- add Dependabot with grouped updates and cooldowns
- publish to crates.io with trusted publishing
- add zizmor and harden workflows
- Remove unused signatory dependency
- update dependencies
- Update CODEOWNERS
