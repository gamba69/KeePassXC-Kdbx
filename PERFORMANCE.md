# Performance and memory

## Final measured 0.3.6.10 baseline (2026-12-03)

Source: maintainer's full-build test-results archive, .NET SDK 10.0.403, Windows build 26100. No production algorithm changed from 0.3.6.9. These are in-process observations, not isolated cross-version benchmarks.

| Entries | Attachment occurrences | Pool objects | Pool construction (ms) | Pool thread allocations (bytes) | UUID resolution (ms) | UUID thread allocations (bytes) |
|---:|---:|---:|---:|---:|---:|---:|
| 256 | 512 | 256 | 2.629 | 135880 | 0.316 | 67584 |
| 2048 | 4096 | 2048 | 25.587 | 1254936 | 3.451 | 540672 |

Allocations for these probes match 0.3.6.9 exactly. Timing varies between runs; do not infer a regression or speedup without matched repeated isolated measurements.

Medians of three save/open samples per workload (process-wide managed allocation deltas, not peak memory):

| Cipher / format | Compression | Attachment (MiB) | Save (ms) | Open (ms) | Managed allocation delta (MiB) |
|---|---|---:|---:|---:|---:|
| Aes256Cbc / Kdbx3 | True | 1 | 152.292 | 23.050 | 1.216 |
| Aes256Cbc / Kdbx3 | True | 16 | 1710.093 | 386.832 | 16.233 |
| ChaCha20 / Kdbx4 | False | 1 | 93.816 | 17.894 | 1.338 |
| ChaCha20 / Kdbx4 | False | 16 | 499.070 | 284.821 | 16.363 |
| ChaCha20 / Kdbx4 | False | 64 | 1679.018 | 1133.256 | 64.397 |
| Twofish256Cbc / Kdbx4 | True | 1 | 103.328 | 23.435 | 1.480 |
| Twofish256Cbc / Kdbx4 | True | 16 | 1154.638 | 373.394 | 16.494 |
| Twofish256Cbc / Kdbx4 | True | 64 | 4202.114 | 1561.739 | 64.539 |

Largest reported lifetime process peak working set: 802037760 bytes (764.88 MiB). The peak includes previous work in the test host; no per-operation peak, memory leak verdict or relative cipher performance is inferred. Different compression settings and wire versions are not directly comparable.

## Measured 0.3.6.9 baseline (2026-12-03)

Source: the full-build test-results archive from the maintainer, .NET SDK 10.0.403, Windows. This is a historical observation for 0.3.6.9, not a benchmark result for 0.3.6.10. The build reports 683/683 unit, 12/12 integration and 12/12 package-consumer test executions passed, with zero failures. Union line coverage: 4305/4434 (97.09%); unit branch rate 92.42%, integration branch rate 41.54%. All seven configured line-coverage thresholds passed. The branch rates are suite-local and must not be added or merged by averaging.

| Entries | Attachment occurrences | Pool objects | Pool construction (ms) | Pool thread allocations (bytes) | UUID resolution (ms) | UUID thread allocations (bytes) |
|---:|---:|---:|---:|---:|---:|---:|
| 256 | 512 | 256 | 2.295 | 135880 | 0.223 | 67584 |
| 2048 | 4096 | 2048 | 18.344 | 1254936 | 2.000 | 540672 |

Eight times more entries and attachment occurrences resulted in 7.99x pool-construction time and 8.97x total UUID-resolution time. These two in-process samples support near-linear scaling for this workload only. There is no matched 0.3.6.8 baseline in the archive; no cross-version speedup or latency guarantee is inferred.

The following are medians of three full-build `RepeatedRoundTripAndMeasurements` samples per case (not the isolated benchmark). Allocations are process-wide managed allocation deltas over the measured save/open cycle, not resident memory or peak memory. The source model and input attachment already exist before the measured cycle. Different compression settings and wire formats prevent direct attribution of differences to cipher performance.

| Cipher / format | Compression | Attachment (MiB) | Save (ms) | Open (ms) | Managed allocation delta (MiB) |
|---|---|---:|---:|---:|---:|
| Aes256Cbc / Kdbx3 | True | 1 | 142.250 | 23.665 | 1.216 |
| Aes256Cbc / Kdbx3 | True | 16 | 1639.615 | 341.066 | 16.233 |
| ChaCha20 / Kdbx4 | False | 1 | 66.112 | 17.547 | 1.338 |
| ChaCha20 / Kdbx4 | False | 16 | 520.130 | 280.025 | 16.363 |
| ChaCha20 / Kdbx4 | False | 64 | 1637.515 | 1123.065 | 64.397 |
| Twofish256Cbc / Kdbx4 | True | 1 | 97.624 | 22.178 | 1.480 |
| Twofish256Cbc / Kdbx4 | True | 16 | 988.110 | 371.140 | 16.494 |
| Twofish256Cbc / Kdbx4 | True | 64 | 3925.058 | 1458.727 | 64.539 |

The largest reported lifetime process peak working set was 757387264 bytes (722.30 MiB); it is cumulative across the test host, not an isolated per-operation peak. Repeat on the same host with the same runtime, workload and instrumentation before claiming a regression or improvement. No machine-dependent timing assertion is introduced. The final coverage regression suite deliberately uses deterministic cancellation within a controllable KDF/provider and tests cancellation before Argon2 admission. It does not claim deterministic cancellation inside an active Bouncy Castle Argon2 computation.

## Index scaling (0.3.6.9)

Binary pool construction indexes candidates by SHA-256, length and protection flag, verifies exact bytes before reuse, and retains the first matching pool address. Pinned holes are not candidates; orphan entries are still appended separately. For distinct contents the former quadratic number of whole-array comparisons is replaced by hashing each distinct array/protection pair once (plus pinned addresses) and expected constant-time candidate lookup. Equal contents still require exact comparison; hashing also has a cost for small or single-attachment databases. The temporary index stores digests and addresses, not additional attachment buffers. It is discarded after construction; cancellation is checked between objects and before/after each hash, not inside the synchronous hash primitive.

UUID references use expected constant-time lookup for unambiguous attached identifiers. Collision buckets are allocated only for duplicate identifiers; edits, attachment/detachment and reloads maintain both maps. History remains outside the live index. Searches by other fields retain the prior traversal semantics. UUID edits do not rewrite REF text. The mutable model must still not be edited concurrently with I/O.

`IndexPerformanceTests.ManyEntriesAndAttachments` exercises 256 and 2048 live entries with equal-length, mostly identical-prefix binary payloads and independent duplicate arrays, verifies pool content and all UUID lookups, and writes `index-scaling-256.csv` / `index-scaling-2048.csv` under `artifacts/test-results/` when `KDBX_QA_RESULTS` is set. It records pool construction and reference-resolution milliseconds plus current-thread allocation deltas. These are instrumented in-process probes, not isolated benchmarks; no timing thresholds are used. Compare raw measurements with matching runtime, coverage instrumentation and hardware. Existing coverage thresholds are unchanged; use `coverage-summary.json` and `coverage-uncovered.csv` from a successful full build to target remaining lines. Suite-local branch rates are not a merged branch-coverage metric.

The I/O pipeline uses block-sized buffers and fixed 64 KiB cipher scratch buffers rather than full serialized, compressed and encrypted copies. The mutable model, local XML fragments, decoded attachments, per-field protected-value buffers and KDF working area remain allocated. The resource policy is not a bound on the process working set.

Measure Release and Native AOT with synthetic vaults: small text-only records, many small records, 1/16/64 MiB attachments, compressible and high-entropy input, both KDBX generations and all supported ciphers. Record encoded size, wall-clock time (including and excluding KDF), allocated bytes, process working set/peak, cancellation latency and file preservation. Repeat each case at least three times in isolated processes with fixed KDF parameters. Compare against 0.2.2.

`QualityAssuranceTests.RepeatedRoundTripAndMeasurements` writes measured CSV files under `artifacts/test-results/` on each build. Quick mode uses two repeats with 1 MiB deterministic high-entropy attachments; `build.bat` uses three repeats with 1/16 MiB for KDBX 3 (base64 XML limit) and 1/16/64 MiB for KDBX 4. It records wall-clock save/open milliseconds, file size, current-thread and process-wide managed allocation deltas across both operations, collection counts, heap and LOH size after the last GC, process working set and process lifetime peak working set. The test host is isolated from other test collections, but a lifetime peak may include previous cases; these are smoke/stress measurements, not isolated per-case peak or cross-version benchmark claims. An opt-in isolated-process attachment comparison is available below. Isolated many-record timing measurements and AOT peak-memory benchmarks remain release work. No numerical performance result is claimed without execution.

For shared-admission tests, record active file operations, active KDFs, requested aggregate KDF memory, queue length and wait latency. Compare single and concurrent vaults with the same settings. Do not equate requested Argon2 memory with measured peak working set.

Full builds report the thirty slowest completed xUnit cases from TRX. Older fixture timings are not comparable with the current build without rerunning on the same environment. The original independent fixtures and their cryptographic parameters are unchanged.

AES-KDF batches its two ECB blocks per round. Argon2 requests with multiple lanes and at least 16 MiB of memory use Bouncy Castle task-based lane execution when more than one processor is available; smaller requests use serial execution. The encoded KDF parameters, output, admission and cancellation contract do not change. Current-thread allocation metrics do not count worker-thread allocations. Cipher span I/O avoids intermediate rented copies. Legacy binary pools stream GZip directly into XML base64 output; input uses guarded XML character chunks and batch base64 decoding into GZip or raw binary streams. Contiguous 8192-character blocks bypass symbol staging and large consumer reads decode directly into their destination; XML whitespace, fragmented nodes, terminal padding, cancellation and byte limits are still checked. The final attachment array is still required by the mutable model; the bounded pooled accumulator can temporarily retain another attachment-sized set of chunks. Pool capacity may remain reserved by the runtime. Known V4 attachments are read into their final arrays and written in bounded chunks. Authenticated block buffers are reused and wiped before returning to the pool. Retained binary snapshots stay independent of mutable referenced model data. Compression level and test workloads are unchanged. Measure the actual improvement on the same host before making speed claims.

## Isolated attachment benchmark

After a successful `build.bat`, run `powershell -ExecutionPolicy Bypass -File scripts/benchmark.ps1` from the repository root. The default matrix uses 16 MiB of deterministic high-entropy data, KDBX 3.1/4.0/4.1, AES-256/ChaCha20/Twofish, both compression settings, and three fresh test hosts per case. `-SizesMiB 1,16,64 -Repeats 5` expands the matrix (64 MiB is omitted for V3 because of the default XML limit). This is a separate benchmark, not another build mode; ordinary full builds keep their existing stress workloads.

The script produces raw samples and per-metric median/min/max CSV under `artifacts/benchmarks/`, including paired `save_open_ms` totals (calculated before aggregating). To target legacy read performance, run `./scripts/benchmark.ps1 -Versions '3.1' -Ciphers Aes256Cbc -Compression true -SizesMiB 16 -Repeats 5` from PowerShell. To check V4 regressions under matched compression, run `./scripts/benchmark.ps1 -Versions '4.0','4.1' -Ciphers ChaCha20,Twofish256Cbc -Compression false,true -SizesMiB 16,64 -Repeats 5`. Use the same settings on both versions; do not infer regression or improvement from non-isolated suite timings. Each host warms the file round-trip once, measures save/open and independent AES-KDF, Argon2id, cipher-write, gzip-write, XML-write and raw file I/O probes. Component probes are independent synthetic workloads, not additive measurements of internal pipeline stages. The XML probe includes legacy attachment gzip/base64. The raw file probe uses only synthetic data; filesystem cache effects remain. Process-wide allocation includes the test host and workers, and GC heap/LOH snapshots reflect the last GC, not actual peak; process peak working set is lifetime-wide, including the warmup. There are no timing-based pass/fail thresholds. Use identical environment and options for comparisons.

The streaming path preserves an eager public model, not lazy attachment loading. Custom icons, inline attachment values and opaque XML fragments can still require local buffered XML and decoded arrays. No claim of measured speedup is made before running the benchmark.
