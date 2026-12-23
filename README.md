# SOTIF Plausibility Gate

Plausibility check of driving commands per ISO 21448, with post-quantum and V2X extensions for a
zonal gateway.
A reference implementation by [norxs Technology LLC](https://www.norxs.com/).

[![CI](https://github.com/norxs-tech/sotif-plausibility-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/norxs-tech/sotif-plausibility-gate/actions/workflows/ci.yml)
[![CodeQL](https://github.com/norxs-tech/sotif-plausibility-gate/actions/workflows/codeql.yml/badge.svg)](https://github.com/norxs-tech/sotif-plausibility-gate/actions/workflows/codeql.yml)

| | |
|---|---|
| **Version** | 0.3.2 · [Releases](https://github.com/norxs-tech/sotif-plausibility-gate/releases) · [Changes](CHANGELOG.md) |
| **Language** | C++14, AUTOSAR C++14 guidelines |
| **Target** | Cortex-A53 with Linux; post-quantum modules also on the Cortex-M7 |
| **Designed for** | ISO 21448, ISO/SAE 21434 |
| **Compliance** | [ISO/IEC 5230 and ISO/IEC 18974](docs/COMPLIANCE.md) |
| **Part of** | [Zonal E/E reference stack](https://www.norxs.com/capability/zonal#sotif-plausibility-gate), www.norxs.com |
| **Bill of materials** | [SPDX 2.3](sbom/sotif-plausibility-gate.spdx.json) |
| **License** | [norxs Reference Implementation License v1.0](LICENSE) |

## Overview

Four C++14 modules and one verification harness that extend two other reference
implementations of norxs:
[vehicle-soa-gateway](https://github.com/norxs-tech/vehicle-soa-gateway) and
[zonal-zero-trust-auth](https://github.com/norxs-tech/zonal-zero-trust-auth).

| Module | Purpose | Extends |
|---|---|---|
| [**sotif-gate**](sotif-gate/) | Checks the driving-command candidates of a perception function before they are used, and restricts the vehicle through the safety arbitrator when a candidate is implausible or missing | vehicle-soa-gateway |
| [**v2x-trust-extension**](v2x-trust-extension/) | Checks certificate chain, age and value ranges of received V2X messages | vehicle-soa-gateway, zonal-zero-trust-auth |
| [**pqc-signature-extension**](pqc-signature-extension/) | Hybrid authentication: a node needs a valid ECDSA-P256 signature and a valid ML-DSA-65 signature | zonal-zero-trust-auth |
| [**pqc-kem-extension**](pqc-kem-extension/) | Platform interface for ML-KEM-768 | zonal-zero-trust-auth |
| [**formal-verification**](formal-verification/) | Runs the safety arbitrator through every combination of failed sensor domains and external requests | vehicle-soa-gateway |

The modules have no heap allocation, no exceptions and no third-party dependency. The
sources of the two companion repositories that they need are in `vendor/`, each file with
its commit and SHA-256 value; CI compares them with their repositories.

What an integrator has to add for use in a product is
listed under [Status and limitations](#status-and-limitations).

![Where the modules apply: V2X trust check, plausibility gate and hybrid authentication](docs/img/structure.svg)

## Verification

| Check | Result |
|---|---|
| Unit tests (ASan and UBSan, GCC and Clang) | **55 of 55 passed** |
| Safety arbitrator, 128 combinations of failed domains × 7 requests | **896 runs, 7 properties hold** |
| Line / function / branch coverage of the modules | **99.7 % / 100 % / 99.5 %** (gcovr) |
| MC/DC | **45 of 45** conditions in decisions with several conditions; of the decisions with one condition, 48 of 49 have been true and false. The [coverage record](docs/COVERAGE_DEVIATIONS.md) gives the reason for the other one |
| Mutation check: 37 deliberate faults in the four modules | 37 found by the tests |
| cppcheck (`--enable=all`) | 0 findings |
| Largest stack frame, Cortex-A53, GCC 12.2, `-Os` | 576 bytes |
| Largest stack frame, Cortex-M7, GCC 12.2, `-Os` | 168 bytes |

The single line without coverage is recorded in
[docs/COVERAGE_DEVIATIONS.md](docs/COVERAGE_DEVIATIONS.md). The findings of the
verification harness are in
[formal-verification/docs/FINDINGS.md](formal-verification/docs/FINDINGS.md).

## Status and limitations

- **Limits of the gate.** The values in `SotifPlausibilityConfig` are examples. ISO 21448
  requires limits that are derived from the function, its operational design domain and
  field data, together with a validation target. That work belongs to the vehicle project.
- **Scope of the gate.** The gate finds implausible and missing outputs. It cannot find an
  output that is wrong while both confidence estimates are high and agree. The quality of
  the second estimate therefore decides how useful the check is.
- **One monitor per arbitrator.** `SafetyArbitrator::RequestMinimumState()` holds one
  request. A second monitor in the same gateway needs a combination of the requests in
  front of it.
- **No post-quantum algorithms.** The repository defines the interfaces for ML-KEM-768 and
  ML-DSA-65 and contains no implementation of them. The providers that are included refuse
  every call, so a build without a real provider authenticates nobody.
- **V2X profile.** Frame layout and certificate are simplified and not compatible with
  IEEE 1609.2. Revocation, application permissions (PSID), region checks and the change of
  the root key are missing. The time in a message has a resolution of one second, so a
  copy is accepted as long as the original would be.
- **Content of V2X messages.** A valid signature shows who has sent a message. Whether the
  position and speed in it are true is for the consumer to check with its own sensors.
- **Threads.** The classes are not thread-safe except for the counters of the gate.
- Coverage and MC/DC are measured on the host with tools that are not qualified. There is no
  safety case, no independent assessment and no certification for this code.

## Build and test

Requirements: CMake 3.20 or later, Ninja or Make, and a C++14 compiler (CI uses GCC 13 and
Clang 18). The tests need no test framework.

```bash
# Tests and verification harness on the host
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DSPG_SANITIZE=ON
cmake --build build
ctest --test-dir build --output-on-failure

# Libraries for a Cortex-A53 with Linux
cmake -B build-a53 -G Ninja -DCMAKE_TOOLCHAIN_FILE=cmake/Toolchain-A53.cmake \
      -DCMAKE_BUILD_TYPE=Release -DSPG_BUILD_TESTS=OFF
cmake --build build-a53 --target sotif_gate v2x_trust pqc_kem pqc_signature

# Post-quantum modules for a Cortex-M7
cmake -B build-m7 -G Ninja -DCMAKE_TOOLCHAIN_FILE=cmake/Toolchain-M7.cmake \
      -DCMAKE_BUILD_TYPE=Release -DSPG_BUILD_TESTS=OFF
cmake --build build-m7 --target pqc_kem pqc_signature
```

| Option | Default | Effect |
|---|---|---|
| `SPG_BUILD_TESTS` | `ON` | Tests and harness, host only |
| `SPG_SANITIZE` | `OFF` | AddressSanitizer and UndefinedBehaviorSanitizer |
| `SPG_COVERAGE` | `OFF` | Instrumentation for gcov |
| `SPG_WARNINGS_AS_ERRORS` | `ON` | `-Werror` for the code of this repository |

Supply chain checks:

```bash
python3 tools/check_vendor.py             # vendor/ against the recorded SHA-256 values
python3 tools/check_vendor.py --upstream  # and against the companion repositories
python3 tools/generate_sbom.py --check    # bill of materials against the source tree
```

## Documentation

| Document | Content |
|---|---|
| [sotif-gate](sotif-gate/) | Module description |
| [v2x-trust-extension](v2x-trust-extension/) | Module description |
| [pqc-signature-extension](pqc-signature-extension/) | Module description |
| [pqc-kem-extension](pqc-kem-extension/) | Module description |
| [Findings of the harness](formal-verification/docs/FINDINGS.md) | Exhaustive check of the safety arbitrator |
| [Coverage record](docs/COVERAGE_DEVIATIONS.md) | Lines without coverage and the reason |
| [Compliance](docs/COMPLIANCE.md) | ISO/IEC 5230, ISO/IEC 18974 |
| [Changelog](CHANGELOG.md) | Changes of every version |

## Releases

Every release is built by GitHub Actions from a tagged commit whose checks have passed. It
contains the source archive, the bill of materials, SHA-256 checksums and a signed attestation
of its origin. To check a download:

```bash
sha256sum --check SHA256SUMS
gh attestation verify sotif-plausibility-gate-0.3.2.tar.gz --repo norxs-tech/sotif-plausibility-gate
```

## Support and security

| Subject | Contact |
|---|---|
| Question, defect, proposal | [Issues](https://github.com/norxs-tech/sotif-plausibility-gate/issues) |
| Vulnerability | security@norxs.com, in private. See [SECURITY.md](SECURITY.md) |
| License, integration, work products | contact@norxs.com |

[CONTRIBUTING.md](CONTRIBUTING.md) describes the rules for changes.

## License

[norxs Reference Implementation License v1.0](LICENSE). The source can be read and evaluated;
use in a product requires a [commercial license](https://www.norxs.com/licensing).

norxs supplies the license together with the work that a vehicle programme needs:
ISO 21448 work products (triggering conditions, limits, validation target), integration of ML-KEM
and ML-DSA providers on the target controller, ISO/SAE 21434 and ISO 26262 work products and
maintenance.

(c) 2026 norxs Technology LLC
