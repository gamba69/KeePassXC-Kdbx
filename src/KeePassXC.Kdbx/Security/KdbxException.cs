using System.Security.Cryptography;
using System.Xml;

namespace KeePassXC.Kdbx;

/// <summary>Machine-readable failure categories for database file operations.</summary>
public enum KdbxErrorCode
{
    /// <summary>The credentials or header authentication could not be verified.</summary>
    Authentication,
    /// <summary>An integrity check failed.</summary>
    Integrity,
    /// <summary>The input is malformed or truncated.</summary>
    Format,
    /// <summary>The format feature is not supported.</summary>
    Unsupported,
    /// <summary>A configured processing limit was exceeded.</summary>
    ResourceLimit,
    /// <summary>The destination changed or an operation is already active.</summary>
    Conflict,
    /// <summary>A required credential component is missing.</summary>
    Credential,
    /// <summary>The requested save could discard data.</summary>
    DataLossRisk
}

/// <summary>A classified database operation failure with a fixed, non-secret diagnostic message.</summary>
public sealed class KdbxException : Exception
{
    /// <summary>Gets the failure category.</summary>
    public KdbxErrorCode Code { get; }

    internal KdbxException(KdbxErrorCode code) : base(code switch
    {
        KdbxErrorCode.Authentication => "KDBX authentication failed.",
        KdbxErrorCode.Integrity => "KDBX integrity verification failed.",
        KdbxErrorCode.Format => "Malformed or truncated KDBX data.",
        KdbxErrorCode.Unsupported => "Unsupported KDBX feature.",
        KdbxErrorCode.ResourceLimit => "KDBX resource limit exceeded.",
        KdbxErrorCode.Conflict => "KDBX file or operation conflict.",
        KdbxErrorCode.Credential => "Missing or invalid KDBX credential component.",
        KdbxErrorCode.DataLossRisk => "Saving is refused because data may be lost.",
        _ => "KDBX operation failed."
    }) => Code = code;
}

// Keep existing internal parser exception types for regression tests. Classification never relies on message text.
internal static class KdbxFailure
{
    private static readonly object Marker = new();

    internal static InvalidDataException Mark(KdbxErrorCode code, string message, Exception? inner = null)
    {
        var error = new InvalidDataException(message, inner);
        error.Data[Marker] = code;
        return error;
    }

    internal static InvalidOperationException MissingCredential()
    {
        var error = new InvalidOperationException("Composite key has no components.");
        error.Data[Marker] = KdbxErrorCode.Credential;
        return error;
    }

    internal static bool TryClassify(Exception error, out KdbxErrorCode code)
    {
        if (error.Data[Marker] is KdbxErrorCode marked) { code = marked; return true; }
        // XML readers can wrap a marked stream failure. Retain the original fixed category.
        if (error is XmlException)
        {
            for (Exception? inner = error.InnerException; inner is not null; inner = inner.InnerException)
                if (inner.Data[Marker] is KdbxErrorCode nested) { code = nested; return true; }
        }
        switch (error)
        {
            case KdbxException: break;
            case EndOfStreamException or InvalidDataException or FormatException or XmlException or System.Text.DecoderFallbackException:
                code = KdbxErrorCode.Format; return true;
            case NotSupportedException:
                code = KdbxErrorCode.Unsupported; return true;
            case Org.BouncyCastle.Crypto.DataLengthException:
                code = KdbxErrorCode.Format; return true;
            case CryptographicException or Org.BouncyCastle.Crypto.InvalidCipherTextException:
                code = KdbxErrorCode.Authentication; return true;
        }
        code = default;
        return false;
    }
}
