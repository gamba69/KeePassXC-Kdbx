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
    Commit
}
