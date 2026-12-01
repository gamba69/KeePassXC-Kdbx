namespace KeePassXC.Kdbx;

/// <summary>Admission policy shared by all database operations and built-in KDFs in this loaded library instance.</summary>
public static class KdbxConcurrency
{
    /// <summary>Changes the admission policy while no operations or waiters are active. The memory budget covers requested Argon2 memory, not actual process memory.</summary>
    public static void Configure(int maxOperations, int maxConcurrentKdfs, int maxKdfMemoryKib, int maxQueuedOperations)
    {
        if (maxOperations < 1) throw new ArgumentOutOfRangeException(nameof(maxOperations));
        if (maxConcurrentKdfs < 1) throw new ArgumentOutOfRangeException(nameof(maxConcurrentKdfs));
        if (maxKdfMemoryKib < 1) throw new ArgumentOutOfRangeException(nameof(maxKdfMemoryKib));
        if (maxQueuedOperations < 0) throw new ArgumentOutOfRangeException(nameof(maxQueuedOperations));
        ResourceAdmission.Configure(maxOperations, maxConcurrentKdfs, maxKdfMemoryKib, maxQueuedOperations);
    }
}

internal static class ResourceAdmission
{
    private static readonly object Gate = new();
    private static int _maxOperations = 2, _maxKdfs = 1, _maxMemory = 1024 * 1024, _maxQueued = 32;
    private static int _operations, _kdfs, _memory, _operationWaiters, _kdfWaiters;
    [ThreadStatic] private static bool _inOperation;
    [ThreadStatic] private static bool _inKdf;

    internal static void Configure(int operations, int kdfs, int memory, int queued)
    {
        lock (Gate)
        {
            if (_operations != 0 || _kdfs != 0 || _operationWaiters != 0 || _kdfWaiters != 0)
                throw new KdbxException(KdbxErrorCode.Conflict);
            _maxOperations = operations;
            _maxKdfs = kdfs;
            _maxMemory = memory;
            _maxQueued = queued;
        }
    }

    internal static IDisposable EnterOperation(CancellationToken ct) => Enter(false, 0, ct);
    internal static IDisposable EnterKdf(IKdf kdf, CancellationToken ct) =>
        Enter(true, kdf is Argon2Kdf argon ? argon.MemoryKib : 0, ct);

    private static IDisposable Enter(bool kdf, int memory, CancellationToken ct)
    {
        // A callback or custom KDF cannot recursively acquire the same kind of lease.
        if (kdf ? _inKdf : _inOperation || _inKdf)
            throw new KdbxException(KdbxErrorCode.Conflict);
        ct.ThrowIfCancellationRequested();
        lock (Gate)
        {
            if (kdf && memory > _maxMemory) throw new KdbxException(KdbxErrorCode.ResourceLimit);
            bool Available() => kdf ? _kdfs < _maxKdfs && memory <= _maxMemory - _memory : _operations < _maxOperations;
            if (!Available())
            {
                // Separate bounded queues avoid a database waiter blocking its own KDF admission.
                if ((kdf ? _kdfWaiters : _operationWaiters) >= _maxQueued)
                    throw new KdbxException(KdbxErrorCode.ResourceLimit);
                if (kdf) _kdfWaiters++; else _operationWaiters++;
                try
                {
                    while (!Available())
                    {
                        ct.ThrowIfCancellationRequested();
                        Monitor.Wait(Gate, 50);
                    }
                }
                finally { if (kdf) _kdfWaiters--; else _operationWaiters--; }
            }
            ct.ThrowIfCancellationRequested();
            var lease = new Lease(kdf, memory);
            if (kdf) { _kdfs++; _memory += memory; _inKdf = true; }
            else { _operations++; _inOperation = true; }
            return lease;
        }
    }

    // All leases are synchronous/thread-affine. The asynchronous public API runs a complete operation on a worker.
    private sealed class Lease(bool kdf, int memory) : IDisposable
    {
        private bool _disposed;
        public void Dispose()
        {
            lock (Gate)
            {
                if (_disposed) return;
                _disposed = true;
                if (kdf) { _kdfs--; _memory -= memory; _inKdf = false; }
                else { _operations--; _inOperation = false; }
                Monitor.PulseAll(Gate);
            }
        }
    }
}
