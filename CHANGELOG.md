# Changelog

The versions follow [Semantic Versioning](https://semver.org/).

## [0.3.6] - 2026-12-29

This release replaces all earlier ones.

- `sotif-gate`: checks the driving-command candidates of a perception function for values, age, order,
  confidence, agreement, calibration and presence, and restricts the vehicle through the safety arbitrator.
- `v2x-trust-extension`: checks certificate chain, age and value ranges of received V2X messages.
- `pqc-signature-extension`: a node needs a valid ECDSA-P256 signature and a valid ML-DSA-65 signature.
- `pqc-kem-extension`: platform interface for ML-KEM-768.
- `formal-verification` runs the safety arbitrator through 896 combinations of failed sensor domains
  and external requests.
- `vendor/` holds the files of vehicle-soa-gateway 2.2.6 and zonal-zero-trust-auth 2.1.6 that the
  modules need, each with its commit and SHA-256 value.
- 65 tests on x86_64 and aarch64, two of them with several threads. They cover 100 % of the lines and
  100 % of the branches. MC/DC: 46 of 46 conditions in decisions with several conditions. With every
  condition replaced by true and by false, the tests find 193 of 194 errors.
- Builds for the Cortex-A53 and the Cortex-M7.
- Source archive, SPDX bill of materials, results of the tests, SHA-256 checksums, and signed
  attestations of the origin and of the tests.

## Earlier versions

Versions before 0.3.6 are withdrawn and must not be used: some of them contain defects in safety and
security functions.
