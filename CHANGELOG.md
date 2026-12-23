# Changelog

All notable changes are listed here. The versions follow
[Semantic Versioning](https://semver.org/).

## [0.3.2] - 2026-12-24

### Added

- `tools/check_mcdc.py` and the CI job `mcdc`: MC/DC with GCC 14, 45 of 45 conditions, open decision in
  `docs/COVERAGE_DEVIATIONS.md`.

### Changed

- The repository autosar-soa-gateway is called vehicle-soa-gateway now.
- Terms for contributions in `CONTRIBUTING.md`: norxs may also pass contributions on under other
  terms, including those of a commercial license.
- `NOTICE`: trademarks, and the rights of others that the license does not cover.
- `vendor/`: the files are those of vehicle-soa-gateway 2.2.2 and zonal-zero-trust-auth 2.1.2, unchanged
  since version 0.2.1.
- The release workflow can also be started by hand; it then creates the tag of the version.

## [0.2.1] - 2026-12-22

- Documents revised, drawing of the structure added. Copies of autosar-soa-gateway 2.1.1 and
  zonal-zero-trust-auth 2.0.1. The behaviour is unchanged.

## [0.2.0] - 2026-12-22

The interfaces of `sotif-gate`, `pqc-signature-extension` and `v2x-trust-extension` have changed.

### Security

- **sotif-gate:** the gate requests a minimum state from the arbitrator of autosar-soa-gateway
  (`RequestMinimumState()`), which commands the more severe state and remains the only sender.
- **sotif-gate:** only accepted candidates move the reference for replays, and it expires with the
  age limit.
- **pqc-signature-extension:** `HybridAuthGate::ProcessAuthResponse()` verifies the ML-DSA signature
  before the engine opens a session, with the challenge of the engine and the key of its own table.
- **v2x-trust-extension:** `V2xFreshnessLimits` sets the accepted age of a message. Values outside
  their range are rejected.

### Added

- Build files for all modules, toolchain files for Cortex-A53 and Cortex-M7.
- `vendor/VENDORED.json` and `tools/check_vendor.py`: origin and SHA-256 value of every copied file,
  compared with the companion repositories in CI.
- `tools/generate_sbom.py --check` and `NOTICE`.
- CI: AddressSanitizer and UndefinedBehaviorSanitizer with GCC and Clang, limits for line and branch
  coverage, target builds with a limit for stack frames, clang-tidy, CodeQL.
- Releases with source archive, bill of materials, checksums and an attestation of origin.
- SPDX license identifier in every source file, checked in CI.

### Changed

- formal-verification covers all seven sensor domains and the requests of an external monitor, 896
  combinations. Finding F-03 is closed by `ReportIntegrityViolation()` of autosar-soa-gateway.
- One copy of the companion sources in `vendor/` in place of five.
- v2x-trust-extension: an advisory has 24 bytes and exists only for a trusted message.
- 55 tests (0.1.0: 40).

### Fixed

- sotif-gate: NaN and infinity are rejected in every field; `Supervise()` reports missing
  candidates; an event of the wrong length counts as a rejection; the payload is read as little
  endian; a restriction ends after `recoveryAcceptCount` accepted candidates in a row.
- v2x-trust-extension: a fault of the crypto provider has its own result; `Init()` refuses a missing
  clock.

## Withdrawn versions

Version 0.1.0 (August 2026) contains defects in safety and security functions and must not
be used.
