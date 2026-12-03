# Architecture

## Current implementation boundaries

The file-operation lifetime gate reserves the instance before dispatch and does not hold a monitor across I/O or callbacks. An active operation rejects competing operations and disposal with `Conflict`. Shared admission separately limits running file operations, KDFs and requested Argon2 memory. The model is mutable and requires host-side serialization.

The live-entry index maintains object identity and UUID buckets, updated on UUID changes, attach/detach and reload. A UUID bucket with more than one entry is ambiguous; history is excluded. Binary serialization indexes candidates by SHA-256, length and protection flag and confirms equality by exact bytes. Pinned IDs and sparse legacy holes keep their addresses, and orphan multiplicity is preserved. Read-time repeated attachment references materialize independent mutable arrays. Consequently disk deduplication does not bound expanded model memory; resource checks charge each materialized occurrence and retained private snapshots.

The independent .NET 10 library separates the public model and database facade from KDBX framing, XML serialization, credentials and cryptography. It has no UI, host-application or cloud-service dependency. BouncyCastle supplies primitives not provided by the current .NET implementation.

| Area | Responsibility |
| --- | --- |
| Core | Version, signatures, field references and identifiers |
| Kdbx | Outer/inner headers, authenticated blocks, XML model mapping |
| Crypto | KDFs, symmetric ciphers and protected value streams |
| Keys | Composite key components and derived/encryption key lifecycle |
| Models | Mutable groups, entries, metadata, attachments and history |
| Security | Resource limits, bounded buffers, model validation, failure classification, conflict fingerprints and loss guard |

The database facade takes ownership of a private credential snapshot, coordinates file operations, and maintains the last successful file fingerprint. Save writes to a same-directory temporary file, flushes, verifies the destination fingerprint and replaces it only after successful serialization. The XML loss guard inventories supported writer vocabulary and flags potentially lossy inputs rather than silently overwriting them. The I/O pipeline uses bounded authenticated/hashed block streams, cipher adapters, optional GZip and a guarded XML reader/writer. The model remains materialized. Legacy binary pool XML uses bounded batch base64 and gzip streams rather than full encoded strings. Contiguous text chunks avoid symbol staging, and sufficiently large reads decode directly into the consumer buffer without bypassing guarded XML traversal. Other local XML fragments and detailed memory profiling remain optimization work. A shared admission controller governs public file I/O and built-in direct/database KDF calls, accounting for requested Argon2 memory and bounded wait queues. Defaults serialize KDF execution and allow two file operations. See SECURITY.md for limits and residual risks.

## Format policy

`KdbxFormatCapabilities` owns exact version eligibility and model-feature preflight. `KdbxSettings` retains the existing generation property for API compatibility and adds explicit version selection. The selected exact version is passed to header creation and write validation. Atomic save updates the database version only after a successful commit. `COMPLIANCE.md` is the cross-version feature inventory and records missing XML/credential/interoperability work.

## Forward XML containers

The guarded reader traverses the document, group, entry and history containers in wire order. The writer emits the same containers via XmlWriter. A whole-database XDocument is no longer constructed. Bounded local XElement fragments remain for metadata, composite values and shallow property mapping. Model installation follows final stream verification. A database-owned preservation store retains opaque direct children, supported container attributes, source sibling slots and orphan binaries. Known and opaque protected values are encrypted in actual emission order. The store is disposed with detached database data and does not clear caller-owned model arrays. Unsupported structures remain a write barrier.

## Ordered model and lifecycle

Group maintains an ordered mixed child list and typed projections. Attach/detach/reorder operations update the projections together. The reader installs children in wire order and the writer emits that order, preserving protected-value stream traversal. Model operations record whole-second movement timestamps, retain previous-parent references where the target supports them, and distinguish removal from permanent deletion. Timestamp presence is retained separately from the scalar public values. No automatic cross-database transfer or merge is implied.

Nested preservation uses per-owner overlays for selected composite fields. Repeated CustomData items and CustomIcons are anchored by key and UUID rather than list position; optional presence-only metadata uses weak owner references. The emitter replays source slots with current typed values and freshly encrypts opaque protected leaves. An unresolved anchor aborts the temporary save. For validated opaque binary references, the original pool is kept in owned storage at its original addresses (referenced mutable arrays are copied; unreferenced arrays transfer ownership), with sparse legacy IDs preserved; new objects append. This trades extra bounded memory and retained ciphertext content for fidelity.

Compatibility policy is assessed centrally. A trusted handler declaration is scoped to an exact extension XML name and a source/target version pair; no secret data is passed to it. The explicit typed-only export passes a separate empty preservation projection through format assessment, model validation, binary pool construction and XML writing. It reuses the existing atomic no-overwrite commit path without updating the source database association.
