# Architecture

The independent .NET 10 library separates the public model and database facade from KDBX framing, XML serialization, credentials and cryptography. It has no UI, host-application or cloud-service dependency. BouncyCastle supplies primitives not provided by the current .NET implementation.

| Area | Responsibility |
| --- | --- |
| Core | Version, signatures, field references and identifiers |
| Kdbx | Outer/inner headers, authenticated blocks, XML model mapping |
| Crypto | KDFs, symmetric ciphers and protected value streams |
| Keys | Composite key components and derived/encryption key lifecycle |
| Models | Mutable groups, entries, metadata, attachments and history |
| Security | Resource limits, bounded buffers, model validation, failure classification, conflict fingerprints and loss guard |

The database facade takes ownership of a private credential snapshot, coordinates file operations, and maintains the last successful file fingerprint. Save writes to a same-directory temporary file, flushes, verifies the destination fingerprint and replaces it only after successful serialization. The XML loss guard inventories supported writer vocabulary and flags potentially lossy inputs rather than silently overwriting them. The I/O pipeline uses bounded authenticated/hashed block streams, cipher adapters, optional GZip and a guarded XML reader/writer. The XML DOM and model remain materialized; full model streaming and memory profiling are pending. A shared admission controller governs public file I/O and built-in direct/database KDF calls, accounting for requested Argon2 memory and bounded wait queues. Defaults serialize KDF execution and allow two file operations. See SECURITY.md for limits and residual risks.
