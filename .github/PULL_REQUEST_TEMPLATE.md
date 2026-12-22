## Summary

<!-- What does this change do, and why? -->

Closes #

## Checklist

- [ ] No heap allocation, exceptions or dynamic containers in the modules
- [ ] The vehicle is restricted through the safety arbitrator only
- [ ] New or changed behaviour has a test that fails without the change
- [ ] All tests and the verification harness pass with AddressSanitizer and UndefinedBehaviorSanitizer
- [ ] Files under `vendor/` are changed with `tools/check_vendor.py --update` only
- [ ] `CHANGELOG.md` is updated, and `docs/` if a limit or a reaction changes
- [ ] `NOTICE` and the bill of materials are updated (`python3 tools/generate_sbom.py`)

Please report vulnerabilities in private, see `SECURITY.md`.
