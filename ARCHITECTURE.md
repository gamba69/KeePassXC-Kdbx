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

The database facade takes ownership of a private credential snapshot, coordinates file operations, and maintains the last successful file fingerprint. Save writes to a same-directory temporary file, flushes, verifies the destination fingerprint and replaces it only after successful serialization. The XML loss guard inventories supported writer vocabulary and flags potentially lossy inputs rather than silently overwriting them. The I/O pipeline uses bounded authenticated/hashed block streams, cipher adapters, optional GZip and a guarded XML reader/writer. The model remains materialized; bounded local XML fragments and memory profiling remain optimization work. A shared admission controller governs public file I/O and built-in direct/database KDF calls, accounting for requested Argon2 memory and bounded wait queues. Defaults serialize KDF execution and allow two file operations. See SECURITY.md for limits and residual risks.

## Format policy

`KdbxFormatCapabilities` owns exact version eligibility and model-feature preflight. `KdbxSettings` retains the existing generation property for API compatibility and adds explicit version selection. The selected exact version is passed to header creation and write validation. Atomic save updates the database version only after a successful commit. `COMPLIANCE.md` is the cross-version feature inventory and records missing XML/credential/interoperability work.

## Forward XML containers

The guarded reader traverses the document, group, entry and history containers in wire order. The writer emits the same containers via XmlWriter. A whole-database XDocument is no longer constructed. Bounded local XElement fragments remain for metadata, composite values and shallow property mapping. Model installation follows final stream verification. Unsupported elements remain a write barrier; opaque preservation is a separate stage.

## Ordered model and lifecycle

Group maintains an ordered mixed child list and typed projections. Attach/detach/reorder operations update the projections together. The reader installs children in wire order and the writer emits that order, preserving protected-value stream traversal. Model operations record whole-second movement timestamps, retain previous-parent references where the target supports them, and distinguish removal from permanent deletion. Timestamp presence is retained separately from the scalar public values. No automatic cross-database transfer or merge is implied.
