# Security Policy

norxs Technology LLC

This policy covers the sotif-plausibility-gate reference implementation. It follows the
**OpenChain Security Assurance Specification (ISO/IEC 18974)** and the
**NIST Cybersecurity Framework**. The mapping is in
[`docs/COMPLIANCE.md`](docs/COMPLIANCE.md).

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.3.6 and later | Yes |
| before 0.3.6 | No. These versions are withdrawn, see [CHANGELOG.md](CHANGELOG.md) |

## Reporting a Vulnerability

If you discover a security vulnerability in this repository, please report it
**privately**. Please do not open a public issue.

- **Email:** security@norxs.com (subject line: `[SECURITY] sotif-plausibility-gate`)
- **Web:** https://www.norxs.com/, contact form (select security topic)

Please include:

1. Affected file(s) and commit hash or release version
2. A description of the vulnerability and its potential impact
3. Steps to reproduce (proof-of-concept code is welcome)
4. Any suggested remediation, if available

### What to expect

| Stage | Target |
|-------|--------|
| Acknowledgement of report | within 2 business days |
| Initial triage and severity assessment (CVSS v3.1) | within 10 business days |
| Status updates to the reporter | at least every 14 days |
| Remediation plan or fix for confirmed issues | within 90 days, severity-dependent |
| Coordinated disclosure | after fix is released, credit given unless anonymity requested |

## Scope Notes for This Reference Implementation

The following properties are part of the design and documented in the README under "Status and
limitations":

- **The integration connects the implementation of ML-KEM and ML-DSA.** The providers that are
  included refuse every call.
- **`SoftwareCryptoProvider` in `vendor/` is a mock for the tests.** It is linked to the
  tests only.
- **The V2X format is simplified.** Revocation, permissions and regions belong to the V2X stack of
  the vehicle.

A way to get a candidate past the gate that one of its checks should have stopped, to
authenticate a node with fewer than two valid signatures, or to obtain an advisory from a
message with a broken chain is in scope and very welcome.

A finding in `vendor/` belongs to the repository that the file comes from. Report it once;
we correct both.

## Security Verification Applied to This Repository

- AddressSanitizer and UndefinedBehaviorSanitizer on all tests, with GCC and Clang
- ThreadSanitizer on the test with several threads, on x86_64 and aarch64
- CodeQL, cppcheck and clang-tidy on every push
- Scan for heap allocation, exceptions and dynamic containers
- Copies in `vendor/` compared with their repositories, file by file
- Actions of the workflows pinned to a commit

(c) 2026 norxs Technology LLC
