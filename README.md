# SOTIF Plausibility Gate

Plausibility check of driving commands per ISO 21448, with post-quantum and V2X extensions for a
zonal gateway.
A reference implementation by [norxs Technology LLC](https://www.norxs.com/).

[![CI](https://github.com/norxs-tech/sotif-plausibility-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/norxs-tech/sotif-plausibility-gate/actions/workflows/ci.yml)
[![CodeQL](https://github.com/norxs-tech/sotif-plausibility-gate/actions/workflows/codeql.yml/badge.svg)](https://github.com/norxs-tech/sotif-plausibility-gate/actions/workflows/codeql.yml)

| | |
|---|---|
| **Version** | 0.3.6 · [Releases](https://github.com/norxs-tech/sotif-plausibility-gate/releases) · [Changes](CHANGELOG.md) |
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

The tasks of the integrator are listed under [Status and limitations](#status-and-limitations).

![Where the modules apply: V2X trust check, plausibility gate and hybrid authentication](docs/img/structure.svg)

## Verification

| Check | Result |
|---|---|
| Unit tests (ASan and UBSan, GCC and Clang) | **65 of 65 passed** |
| Gate, safety arbitrator and diagnostic tasks on several threads | 2 of these tests; ThreadSanitizer finds no data race |
| Safety arbitrator, 128 combinations of failed domains × 7 requests | **896 runs, 7 properties hold** |
| Line / function / branch coverage of the modules | **100 % / 100 % / 100 %** (gcovr) |
| MC/DC | **46 of 46** conditions in decisions with several conditions; all **50** decisions with one condition have been true and false |
| Every condition of the modules replaced by true and by false, one at a time | **193 of 194** errors found by the tests, the other one has no effect ([coverage record](docs/COVERAGE_DEVIATIONS.md)) |
| cppcheck (`--enable=all`) | 0 findings |
| CodeQL (`security-and-quality`) | no open finding, checked with every push |
| Largest stack frame, Cortex-A53, GCC 13.3, `-Os` | 608 bytes |
| Largest stack frame, Cortex-M7, GCC 13.2, `-Os` | 136 bytes |

The findings of the verification harness are in
[formal-verification/docs/FINDINGS.md](formal-verification/docs/FINDINGS.md).

### Platforms

The following platforms (OS/CPU combinations) are tested in CI with every change. The tests of a
release run on its source archive, on x86_64 and aarch64. A release lists seven results, one for each
test program.

| OS | CPU | Compiler |
|---|---|---|
| Linux | x86_64 | GCC 13 and Clang 18 with ASan and UBSan; Clang 18 with ThreadSanitizer; GCC 13, optimized |
| Linux | aarch64 | Clang 18 with ThreadSanitizer; GCC 13, optimized for the Cortex-A53 |

## Status and limitations

- **Limits of the gate.** The values in `SotifPlausibilityConfig` are examples. ISO 21448
  requires limits that are derived from the function, its operational design domain and
  field data, together with a validation target. That work belongs to the vehicle project.
- **Scope of the gate.** The gate finds implausible and missing outputs. An output that is
  wrong while both confidence estimates are high and agree passes it. The quality of the
  second estimate therefore decides how useful the check is.
- **One monitor per arbitrator.** `SafetyArbitrator::RequestMinimumState()` holds one
  request. An integration with a second monitor combines the requests in front of it.
- **Post-quantum algorithms.** The repository defines the interfaces for ML-KEM-768 and
  ML-DSA-65. The integrator connects the implementation of the crypto library or of the
  security engine. The providers that are included refuse every call, so a build without
  such an implementation authenticates nobody.
- **V2X profile.** Frame layout and certificate are the simplified ones of this repository,
  which differ from the encoding of IEEE 1609.2. Revocation, application permissions (PSID),
  region checks and the change of the root key belong to the V2X stack of the vehicle. The
  time in a message has a resolution of one second, so a copy is accepted as long as the
  original would be.
- **Content of V2X messages.** A valid signature shows who has sent a message. The consumer
  checks position and speed with its own sensors.
- **Threads.** One thread calls the functions of an object. The counters, the reason and the
  state of the gate can be read from any thread.
- The vehicle programme adds the validation according to ISO 21448, the safety analyses of the
  vehicle, the qualification of the tools (ISO 26262-8, clause 11), the safety case and the
  certification.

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
| [Coverage record](docs/COVERAGE_DEVIATIONS.md) | Coverage, MC/DC, check of the tests |
| [Compliance](docs/COMPLIANCE.md) | ISO/IEC 5230, ISO/IEC 18974 |
| [Changelog](CHANGELOG.md) | Content of the version |

## Releases

Every release is built by GitHub Actions from a tagged commit whose checks have passed. It
contains the source archive, the bill of materials, the results of the tests, SHA-256 checksums,
and signed attestations of the origin and of the tests. To check a download:

```bash
sha256sum --check SHA256SUMS
gh attestation verify sotif-plausibility-gate-0.3.6.tar.gz --repo norxs-tech/sotif-plausibility-gate
gh attestation verify sotif-plausibility-gate-0.3.6.tar.gz --repo norxs-tech/sotif-plausibility-gate \
  --predicate-type https://in-toto.io/attestation/test-result/v0.1
```

The releases meet [SLSA Build Level 2](https://slsa.dev/spec/v1.2/build-track-basics#build-l2-hosted-build-platform)
through [GitHub artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations).

## Support and security

| Subject | Contact |
|---|---|
| Question, defect, proposal | [Issues](https://github.com/norxs-tech/sotif-plausibility-gate/issues) |
| Vulnerability | security@norxs.com, in private. See [SECURITY.md](SECURITY.md) |
| License, integration, work products | contact@norxs.com |

[CONTRIBUTING.md](CONTRIBUTING.md) describes the rules for changes.

## License

[norxs Reference Implementation License v1.0](LICENSE). The source can be read, compiled and
run for evaluation; use in a product requires a [commercial license](https://www.norxs.com/licensing).

norxs supplies the license together with the work that a vehicle programme needs:
ISO 21448 work products (triggering conditions, limits, validation target), integration of ML-KEM
and ML-DSA providers on the target controller, ISO/SAE 21434 and ISO 26262 work products and
maintenance.

(c) 2026 norxs Technology LLC
