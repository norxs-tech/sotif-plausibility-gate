# Changelog

All notable changes to **sotif-plausibility-gate** are documented here. This project
follows [Semantic Versioning](https://semver.org/).

---

## [0.2.0] — 2026-12-22

The interfaces of `sotif-gate`, `pqc-signature-extension` and `v2x-trust-extension` have
changed. Please update from 0.1.0.

### Security

- **sotif-gate:** the gate sent its own safe-state command into the IPC channel, with its
  own counter next to that of `SafetyArbitrator`. Its command (reduced dynamics) could
  replace a minimal risk condition or an emergency stop. The gate now requests a minimum
  state from the arbitrator (`RequestMinimumState()`, autosar-soa-gateway 2.1.0), which
  commands the more severe of the two states.
- **sotif-gate:** one candidate with a high sequence number blocked the gate for all
  following candidates, and rejected candidates moved the reference for replays. Only
  accepted candidates move it now, and it expires with the age limit.
- **pqc-signature-extension:** `ConfirmHybrid()` ran after the engine had opened a session
  with the classical signature only, and took challenge, identifier and key from the
  caller. `HybridAuthGate::ProcessAuthResponse()` replaces it: it verifies the ML-DSA
  signature first, with the challenge of the engine and the key of its own table.
- **v2x-trust-extension:** a recorded message was accepted as long as its certificate was
  valid. `V2xFreshnessLimits` sets the accepted age.
- **v2x-trust-extension:** signed values outside their range (position, speed, heading)
  were passed on.

### Fixed

- sotif-gate: steering angle and accelerations were not checked for NaN and infinity.
- sotif-gate: missing candidates were not noticed. `Supervise()` reports them.
- sotif-gate: an event of the wrong length was ignored without a trace; it counts as a
  rejection now.
- sotif-gate: the payload was decoded in the byte order of the host; it is little endian.
- sotif-gate: accepted candidates did not leave the adaptor for `SoaServiceManager`;
  `Init()` takes a handler for them.
- sotif-gate: a restriction was never withdrawn. It ends after `recoveryAcceptCount`
  accepted candidates in a row.
- v2x-trust-extension: a fault of the crypto provider was reported as an invalid
  signature.
- v2x-trust-extension: `Init()` accepted a missing clock, which led to a crash later.
- Tests of the V2X chain used one key for all levels and could not notice a wrong issuer.

### Added

- `CMakeLists.txt` for all modules, toolchain files for Cortex-A53 and Cortex-M7.
- CI: ASan and UBSan with GCC and Clang, coverage limits for lines and branches, target
  builds with a limit for stack frames, clang-tidy, CodeQL, pattern scan.
- `vendor/VENDORED.json` and `tools/check_vendor.py`: origin and SHA-256 value of every
  copied file, compared with the companion repositories in CI.
- `tools/generate_sbom.py --check`.
- `NOTICE`.
- A tag creates a release with source archive, bill of materials, checksums and an attestation of
  their origin (`.github/workflows/release.yml`).
- Every source file states its license with an SPDX identifier; CI checks it.

### Changed

- One copy of the companion sources in `vendor/` in place of five:
  autosar-soa-gateway 2.1.0 and zonal-zero-trust-auth 2.0.0.
- formal-verification: the harness covers all seven sensor domains and the requests of an
  external monitor, 896 combinations. Finding F-03 is closed by
  `ReportIntegrityViolation()` of autosar-soa-gateway.
- v2x-trust-extension: the advisory has 24 bytes, the byte `trust_status` is removed. An
  advisory exists only for a trusted message.
- pqc-kem-extension: the mock provider of the tests is removed.
- Tests: 55 (0.1.0: 40).

---

## [0.1.0] — 2026-08-25

### Added

- `sotif-gate/`: `SotifPlausibilityGate` with checks of confidence, calibration drift, age
  and order of perception candidates.
- `pqc-kem-extension/`: `PqcKemPlatformInterface` for ML-KEM-768.
- `pqc-signature-extension/`: `PqcSignaturePlatformInterface` for ML-DSA-65 and
  `HybridAuthGate`.
- `v2x-trust-extension/`: `V2xTrustVerifier` and `V2xNetworkAdapter`.
- `formal-verification/`: exhaustive check of `SafetyArbitrator`. It found that a second
  failed sensor could lead to a less severe state (finding F-02), which has been corrected
  in autosar-soa-gateway.
- CI, SPDX 2.3 bill of materials, `docs/`.
