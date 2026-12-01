namespace KeePassXC.Kdbx;

/// <summary>Stages of database I/O. Byte counts are local to each stage, not a percentage.</summary>
public enum KdbxOperationStage
{
    /// <summary>Fingerprint and check the source file.</summary>
    VerifySource,
    /// <summary>Wait for the process-wide KDF slot.</summary>
    WaitForKdf,
    /// <summary>Derive cryptographic keys.</summary>
    DeriveKey,
    /// <summary>Authenticate, decrypt and decompress payload bytes.</summary>
    ReadPayload,
    /// <summary>Validate and serialize XML and inner-header data.</summary>
    WritePayload,
    /// <summary>Write encoded file bytes.</summary>
    WriteFile,
    /// <summary>Recheck the destination before committing the temporary file.</summary>
    Commit,
    /// <summary>The file operation was accepted by the database instance.</summary>
    Started,
    /// <summary>Waiting for a shared file-operation slot.</summary>
    WaitForResources,
    /// <summary>The operation successfully finished.</summary>
    Completed,
    /// <summary>The operation was canceled before successful completion.</summary>
    Cancelled,
    /// <summary>The operation failed.</summary>
    Failed
}

/// <summary>Immutable observation of a file operation. Byte counts and totals are stage-local.</summary>
public sealed class KdbxOperationProgress
{
    internal KdbxOperationProgress(Guid operationId, KdbxOperationStage stage, long bytesProcessed,
        long? totalBytes, TimeSpan elapsed, KdbxErrorCode? errorCode)
    {
        OperationId = operationId;
        Stage = stage;
        BytesProcessed = bytesProcessed;
        TotalBytes = totalBytes;
        Elapsed = elapsed;
        ErrorCode = errorCode;
    }

    /// <summary>Unique identifier shared by notifications for one operation.</summary>
    public Guid OperationId { get; }
    /// <summary>Current stage, including terminal outcome.</summary>
    public KdbxOperationStage Stage { get; }
    /// <summary>Bytes processed within the current stage.</summary>
    public long BytesProcessed { get; }
    /// <summary>Known stage size, or null when it cannot be established in advance.</summary>
    public long? TotalBytes { get; }
    /// <summary>Elapsed monotonic time since operation acceptance.</summary>
    public TimeSpan Elapsed { get; }
    /// <summary>Classified failure category, if available.</summary>
    public KdbxErrorCode? ErrorCode { get; }
}
