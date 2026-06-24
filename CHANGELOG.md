# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Enterprise pinning support (parity with CNPinning-Apple 1.2). A `CNPinningManager` constructed
  with an `authenticationHost` and a `policySigningKey` can apply a signed enterprise pinning
  policy at runtime via `applyEnterprisePolicy(...)`, replace it with `refreshEnterprisePolicy(...)`,
  and drop it with `signOut()`. Enterprise-supplied chains are layered in front of the app-baked
  configuration; the `authenticationHost` is exempt from enterprise overrides, and
  `CNEnterprisePolicy` enforces its own `iat`/`exp` validity window, contributing its mappings only
  while valid (an expired or not-yet-valid policy is ignored). The active policy's `iat`/`exp` are
  exposed as `java.time.Instant?` via `enterprisePolicyIssuedAt` and `enterprisePolicyExpiry`, and
  `CNEnterprisePolicy` stores them as `Instant`.
- `CNEnterpriseConfiguration` and `CNEnterprisePolicy` types describing an enterprise policy, plus
  the `CNPinningMatches` interface implemented by both `CNConfiguration` and
  `CNEnterpriseConfiguration`.
- JWS verification of signed policies (`JWT`/`JWTHeader`) supporting the RS256/384/512,
  ES256/384/512, and PS256/384/512 algorithms via `java.security.Signature`, with no third-party
  dependencies (a small internal JSON reader/writer parses the verified policy payload).
- New `CNPinningError` cases: `EnterpriseNotConfigured`, `ExistingEnterpriseConfiguration`,
  `MissingEnterpriseConfiguration`, and `InvalidJWSFormat`.

### Fixed

- Nothing yet

### Changed

- `CNPinningManager.getConfiguration(host)` now returns an ordered `List<CNPinningMatches>` (the
  enterprise configuration, when present, followed by the app-baked configuration) instead of a
  single nullable `CNConfiguration`; an empty list means the host is not pinned.

### Removed

- Nothing yet

## [1.1.0] - 2026-06-10

### Added

- Initial reference implementation of Common Name certificate pinning, as described in
  the white paper at https://www.austinsoft.com/white-papers/CNPinning.pdf.
- CN-chain matching primitives: exact, prefix, prefixWithNumber, and suffix.
- Configuration via a specified JSON file and programmatic CNConfiguration.


[unreleased]: https://github.com/austinsoftcom/cnpinning-apple/compare/1.1.0...HEAD
[1.1.0]: https://github.com/AustinSoftCom/CNPinning-Apple/releases/tag/1.1.0
