# Changelog

## [0.1.1] - 2026-12-01

- Accept legitimate Argon2 vaults with more than 100 iterations, including the inherited 135-pass Argon2d fixture. Cap iterations at 1024 and retain the previous worst-case memory-times-iterations budget.
- Add parameter acceptance and rejection regressions without running expensive KDFs in the boundary tests. Preserve the original encrypted fixture and its read tests unchanged.

## [0.1.0] - 2026-12-01

- Establish an independent source baseline with its own package, assembly and namespace identity, .NET 10 target and unified Windows build.
- Preserve upstream model, implementation, tests, fixtures, and MIT attribution.
- Correct Argon2id algorithm UUID and outer-header terminator serialization.
- Bound Argon2 and AES-KDF parameters, outer-header lengths and variant dictionary lengths; reject duplicate variant entries and unsupported Argon2 parameters.
- Introduce an explicit pre-derived composite-key component API with defensive copying. Clear selected temporary key buffers and use constant-time HMAC comparisons.
- Add independent header format assertions, an Argon2id known-answer test, negative cases, and a Native AOT smoke harness generating synthetic databases for external verification.
- Preserve existing XML key-file v2 parsing and its regression tests from the imported revision.
- Add local package verification and SHA-256 output. No publication or upstream integration.
