# SOTIF Plausibility Gate

Plausibility check of driving commands per ISO 21448, with post-quantum and V2X extensions for a
zonal gateway.
A reference implementation by [norxs Technology LLC](https://www.norxs.com/).

[![CI](https://github.com/norxs-tech/sotif-plausibility-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/norxs-tech/sotif-plausibility-gate/actions/workflows/ci.yml)
[![CodeQL](https://github.com/norxs-tech/sotif-plausibility-gate/actions/workflows/codeql.yml/badge.svg)](https://github.com/norxs-tech/sotif-plausibility-gate/actions/workflows/codeql.yml)

| | |
|---|---|
| **Version** | 0.2.0 · [Releases](https://github.com/norxs-tech/sotif-plausibility-gate/releases) · [Changes](CHANGELOG.md) |
| **Language** | C++14, AUTOSAR C++14 guidelines |
| **Target** | Cortex-A53 with Linux; post-quantum modules also on the Cortex-M7 |
| **Designed for** | ISO 21448, ISO/SAE 21434 |
| **Compliance** | [ISO/IEC 5230 and ISO/IEC 18974](docs/COMPLIANCE.md) |
| **Bill of materials** | [SPDX 2.3](sbom/sotif-plausibility-gate.spdx.json) |
| **License** | [norxs Reference Implementation License v1.0](LICENSE) |

---

## What This Is

Four C++14 modules and one verification harness that extend two other reference
implementations of norxs:
[autosar-soa-gateway](https://github.com/norxs-tech/autosar-soa-gateway) and
[zonal-zero-trust-auth](https://github.com/norxs-tech/zonal-zero-trust-auth).

| Module | Purpose | Extends |
|---|---|---|
| [**sotif-gate**](sotif-gate/) | Checks the driving-command candidates of a perception function before they are used, and restricts the vehicle through the safety arbitrator when a candidate is implausible or missing | autosar-soa-gateway |
| [**v2x-trust-extension**](v2x-trust-extension/) | Checks certificate chain, age and value ranges of received V2X messages | autosar-soa-gateway, zonal-zero-trust-auth |
| [**pqc-signature-extension**](pqc-signature-extension/) | Hybrid authentication: a node needs a valid ECDSA-P256 signature and a valid ML-DSA-65 signature | zonal-zero-trust-auth |
| [**pqc-kem-extension**](pqc-kem-extension/) | Platform interface for ML-KEM-768 | zonal-zero-trust-auth |
| [**formal-verification**](formal-verification/) | Runs the safety arbitrator through every combination of failed sensor domains and external requests | autosar-soa-gateway |

The modules have no heap allocation, no exceptions and no third-party dependency. The
sources of the two companion repositories that they need are in `vendor/`, each file with
its commit and SHA-256 value; CI compares them with their repositories.

This is a reference implementation and not a production release. What an integrator has to
add is listed under [Status and Limitations](#status-and-limitations).

---

## Where the Modules Sit

```
  V2X radio          perception domain            zone ECUs
      │                     │                         │
┌─────▼─────────────┐ ┌─────▼─────────────┐ ┌─────────▼────────────────┐
│ V2xNetworkAdapter │ │ SoaServiceManager │ │ HybridAuthGate           │
│ chain, age, range │ │ (soa-gateway)     │ │ ML-DSA-65 and ECDSA      │
└─────┬─────────────┘ └─────┬─────────────┘ └─────────┬────────────────┘
      │ advisory            │ candidate               │ both valid
      ▼               ┌─────▼────────────────┐ ┌──────▼───────────────┐
  consumer compares   │ SotifPlausibilityGate│ │ SpdmProtocolEngine   │
  it with its own     └─────┬──────────┬─────┘ │ (zero-trust-auth)    │
  sensors                   │ accepted │       └──────────────────────┘
                            ▼          │ implausible or missing
                     driving function  │
                                ┌──────▼────────────────────────────┐
     state of the sensor ──────►│ SafetyArbitrator (soa-gateway)    │
     domains                    │ takes the more severe of the two  │
                                └──────┬────────────────────────────┘
                                       ▼
                            Cortex-M7 safety supervisor
```

---

## Verification

| Check | Result |
|---|---|
| Unit tests (ASan and UBSan, GCC and Clang) | **55 of 55 passed** |
| Safety arbitrator, 128 combinations of failed domains × 7 requests | **896 runs, 7 properties hold** |
| Line / function / branch coverage of the modules | **99.7 % / 100 % / 99.5 %** (gcovr) |
| Mutation check: 37 deliberate faults in the four modules | 37 found by the tests |
| cppcheck (`--enable=all`) | 0 findings |
| Largest stack frame, Cortex-A53, GCC 12.2, `-Os` | 576 bytes |
| Largest stack frame, Cortex-M7, GCC 12.2, `-Os` | 168 bytes |

The single line without coverage is recorded in
[docs/COVERAGE_DEVIATIONS.md](docs/COVERAGE_DEVIATIONS.md). The findings of the
verification harness are in
[formal-verification/docs/FINDINGS.md](formal-verification/docs/FINDINGS.md).

---

## Status and Limitations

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
- MC/DC has not been measured. There is no safety case, no independent assessment and no
  certification for this code.

---

## Build Instructions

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

---

## Repository Structure

```
sotif-plausibility-gate/
├── sotif-gate/               Gate for perception candidates
├── v2x-trust-extension/      Chain check and network adapter for V2X messages
├── pqc-signature-extension/  ML-DSA-65 interface and hybrid authentication
├── pqc-kem-extension/        ML-KEM-768 interface
├── formal-verification/      Exhaustive check of the safety arbitrator
├── vendor/                   Copies from the companion repositories, VENDORED.json
├── support/                  Helpers of the tests
├── cmake/                    Toolchain files
├── docs/                     Coverage record, compliance mapping
├── sbom/                     SPDX 2.3 bill of materials
├── tools/                    check_vendor.py, generate_sbom.py
├── .github/                  CI, CodeQL, release, Dependabot, template
├── CHANGELOG.md · CONTRIBUTING.md · SECURITY.md · NOTICE · LICENSE
```

---

## Security

Please report vulnerabilities in private, see [SECURITY.md](SECURITY.md).

---

## Support

| Subject | Way |
|---------|-----|
| Question, defect, proposal | [Issues](https://github.com/norxs-tech/sotif-plausibility-gate/issues) |
| Vulnerability | In private to security@norxs.com, see [SECURITY.md](SECURITY.md) |
| License, integration, work products | contact@norxs.com |

[CONTRIBUTING.md](CONTRIBUTING.md) describes the rules for changes.

---

## License and Commercial Use

This reference implementation is published under the
[norxs Reference Implementation License v1.0](LICENSE). Commercial use requires a separate license
agreement, see [licensing](https://www.norxs.com/licensing).

norxs Technology LLC offers:

- Source rights for use in products
- ISO 21448 work products: triggering conditions, limits, validation target
- Integration of ML-KEM and ML-DSA providers on the target controller
- UN R155 / ISO/SAE 21434 cybersecurity work products
- ISO 26262 safety work products (HARA, FMEA, FTA, DFA)
- Long-term engineering support and maintenance

**Contact:** [www.norxs.com](https://www.norxs.com/) · contact@norxs.com

---

## Standards

AUTOSAR C++14 · ISO 21448 · ISO 26262 · ISO/SAE 21434 · FIPS 203 · FIPS 204 · IEEE 1609.2 · SAE J2735 · SPDX 2.3

---

*(c) 2026 norxs Technology LLC. All rights reserved.*
