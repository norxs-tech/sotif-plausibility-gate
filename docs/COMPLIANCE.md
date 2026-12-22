# Compliance Statement — OpenChain ISO/IEC 5230 · ISO/IEC 18974 · NIST CSF

**Document ID:** SPG-CMP-001
**Revision:** 0.2.0
**Date:** 2026-12-22
**Project:** sotif-plausibility-gate v0.2.0
**Author:** norxs-lab
**(c) 2026 norxs Technology LLC. All rights reserved.**

---

## 1. Purpose

norxs Technology LLC operates an open source program conformant with
**OpenChain ISO/IEC 5230:2020** (license compliance) and **OpenChain ISO/IEC 18974:2023**
(security assurance), aligned with the **NIST Cybersecurity Framework**. This document
shows where the evidence is in this repository.

## 2. OpenChain ISO/IEC 5230 — License Compliance

| Subject | Repository evidence |
|---|---|
| Contact for license questions | contact@norxs.com, subject `[OSS-COMPLIANCE]`, published in [`NOTICE`](../NOTICE) |
| Bill of materials | SPDX 2.3: [`sbom/sotif-plausibility-gate.spdx.json`](../sbom/sotif-plausibility-gate.spdx.json), written by `tools/generate_sbom.py`; CI fails when it does not match the source tree |
| Compliance artifacts | [`LICENSE`](../LICENSE), [`NOTICE`](../NOTICE) and the bill of materials are part of the repository |
| Third-party components | None. `vendor/` holds copies from two repositories of norxs under the same license |

## 3. OpenChain ISO/IEC 18974 — Security Assurance

| Subject | Repository evidence |
|---|---|
| Handling of reported vulnerabilities | [`SECURITY.md`](../SECURITY.md): private channel, stages and times |
| Origin of the copied components | [`vendor/VENDORED.json`](../vendor/VENDORED.json) with repository, version, commit and SHA-256 per file; CI compares them with the companion repositories |
| Checks before a release | All CI jobs pass: tests with ASan and UBSan, coverage limits, clang-tidy, cppcheck, CodeQL, target builds, pattern scan |
| Build environment | Workflow actions pinned to a commit; Dependabot keeps them current |

## 4. ISO 21448 (SOTIF)

| Activity | State |
|---|---|
| Mechanism against implausible outputs | `sotif-gate/`, seven checks with unit tests |
| Triggering conditions of the function | Vehicle project |
| Limits of the gate and validation target | Vehicle project. The values in the code are examples |

## 5. NIST Cybersecurity Framework

| Function | Repository practice |
|---|---|
| **GOVERN** | This document, `LICENSE`, `SECURITY.md` |
| **IDENTIFY** | Bill of materials, origin record of `vendor/` |
| **PROTECT** | Providers without an algorithm refuse every call; a node needs two valid signatures; an event is written only after every check has passed |
| **DETECT** | Counters for each reason of a rejection (`GetReasonCount()`), reason of a refused V2X message (`GetLastTrustStatus()`). Reporting them is a task of the integration |
| **RESPOND** | Process and times in [`SECURITY.md`](../SECURITY.md); the gate restricts the vehicle through the safety arbitrator |
| **RECOVER** | The gate withdraws its request after a number of accepted candidates in a row |

## 6. Scope

ISO/IEC 5230 and ISO/IEC 18974 are specifications for an open source program. This
document shows how the repository follows the processes of that program. The mapping to the
NIST framework is a self-assessment. There is no independent assessment of the code.

---

*(c) 2026 norxs Technology LLC. All rights reserved.*
