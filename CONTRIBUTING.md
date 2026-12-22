# Contributing to the SOTIF Plausibility Gate

Thank you for your interest in contributing. The rules below apply to every change.

---

## License Agreement

By submitting a pull request, you agree that your contribution is made under the
**norxs Reference Implementation License v1.0** (see `LICENSE`) and that you grant
norxs Technology LLC a perpetual, irrevocable, royalty-free license to use, modify,
and redistribute your contribution as part of this project.

---

## Coding Standard

The code follows AUTOSAR C++14. CI checks these rules for the modules:

| Subject | Rule |
|---------|------|
| Language | C++14 without compiler extensions, no warning with the options of `CMakeLists.txt` |
| Memory | No `new`, `malloc` or dynamic container. Sizes are constants |
| Errors | No exceptions. A result that must be checked is marked with `[[gnu::warn_unused_result]]` |
| Reactions | A module requests a minimum state from the safety arbitrator. It never sends a command of its own |
| Cryptography | The modules contain interfaces only. Without a connected provider every operation returns an error |

### File header

```cpp
// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        [file name]
 * @brief       [What the file does and what its user has to know]
 * @project     sotif-plausibility-gate
 * @standards   [Standards that the file implements or follows]
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */
```

---

## Files under `vendor/`

They are copies from [autosar-soa-gateway](https://github.com/norxs-tech/autosar-soa-gateway) and
[zonal-zero-trust-auth](https://github.com/norxs-tech/zonal-zero-trust-auth). A correction belongs
into those repositories. `python3 tools/check_vendor.py --update NAME PATH` then takes the new
state over, and CI compares the copies with their origin.

---

## Tests

- Every change of the behaviour comes with a test that fails without the change.
- Coverage: at least 95 % of the lines and 90 % of the branches. CI checks both.
- The harness in `formal-verification/` has to pass for every combination of its inputs.

```bash
cmake -B build -DSPG_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

---

## Pull Request Process

1. Fork the repository and create a branch from `main`.
2. Update `CHANGELOG.md`, and `docs/` if a limit or a reaction changes.
3. Run `python3 tools/generate_sbom.py` when files have been added, removed or changed.
4. Open a pull request against `main`. All CI jobs have to pass.

---

## Security Vulnerabilities

Please do not open a public issue or pull request. [`SECURITY.md`](SECURITY.md) describes
the private way.

---

## Contact

[www.norxs.com](https://www.norxs.com/) · contact@norxs.com

---

*(c) 2026 norxs Technology LLC. All rights reserved.*
