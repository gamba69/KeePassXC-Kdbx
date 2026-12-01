# Security and limitations

This is an early development baseline, not a completed security audit. Work on copies of databases. The current read policy limits Argon2 to 1 GiB, 1–1024 iterations and 1–64 lanes, with memory at least eight KiB per lane. The product of memory in KiB and iterations may not exceed 104,857,600 KiB-passes (100 GiB-passes), retaining the previous worst-case work bound. This is an approximate work budget, not a runtime guarantee. AES-KDF is limited to 100 million rounds. These are deliberate interim limits, not limits imposed by the KDBX specification; some legitimate existing databases may exceed them. Argon2 version 1.3 only; optional secret/associated data rejected rather than silently ignored. Outer header limited to 16 MiB total and 4 MiB per field. Variant dictionary sizes are validated against the input buffer.

Known remaining review items:

- Complete bounded reading, authenticated block lengths, decompression limits, XML depth and binary attachments; input remains potentially resource-intensive.
- KDF cancellation, cumulative resource budgets, disposal on all failure paths and systematic zeroization. Managed strings cannot be reliably erased. Clearing selected buffers is not a proof of full zeroization.
- Atomic save and recovery, unknown XML/CustomData preservation, version semantics, metadata fidelity, KDF salt regeneration and diagnostics review.
- Independent compatibility matrices with KeePassXC, hardware key integration and actual passkey/TOTP operation. Do not treat internal round trips as proof of interoperability.
- The inherited skipped diagnostic test is for public synthetic fixtures only. Never log real credentials or key material.

Do not use this version for a production vault until the above gates are addressed.
