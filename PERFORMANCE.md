# Performance and memory

The I/O pipeline uses block-sized buffers and fixed 64 KiB cipher scratch buffers rather than full serialized, compressed and encrypted copies. The mutable model, XML DOM, decoded attachments, per-field protected-value buffers and KDF working area remain allocated. The resource policy is not a bound on the process working set.

Measure Release and Native AOT with synthetic vaults: small text-only records, many small records, 1/16/64 MiB attachments, compressible and high-entropy input, both KDBX generations and all supported ciphers. Record encoded size, wall-clock time (including and excluding KDF), allocated bytes, process working set/peak, cancellation latency and file preservation. Repeat each case at least three times in isolated processes with fixed KDF parameters. Compare against 0.2.2.

No benchmark values are claimed for this revision; run measurements in the quality-assurance stage.

For shared-admission tests, record active file operations, active KDFs, requested aggregate KDF memory, queue length and wait latency. Compare single and concurrent vaults with the same settings. Do not equate requested Argon2 memory with measured peak working set.
