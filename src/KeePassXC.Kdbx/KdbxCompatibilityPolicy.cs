namespace KeePassXC.Kdbx;

/// <summary>Controls compatibility decisions without disabling integrity or resource checks.</summary>
public enum KdbxCompatibilityPolicy
{
    /// <summary>Preserve supported data and refuse unsafe saves.</summary>
    Strict,
    /// <summary>Additionally allow registered direct XML extensions to cross supported versions.</summary>
    Preserve,
    /// <summary>Enable explicit export of the typed model to a new file, omitting retained opaque content.</summary>
    AllowDataLoss
}

/// <summary>Trusted application-provided compatibility declaration for a direct namespaced XML extension.
/// No vault contents are passed to this handler. Implementations must be deterministic and side-effect free.</summary>
public interface IKdbxExtensionHandler
{
    /// <summary>Gets the exact nonempty extension namespace URI.</summary>
    string NamespaceUri { get; }
    /// <summary>Gets the exact extension local name.</summary>
    string LocalName { get; }
    /// <summary>Declares that this extension can be copied unchanged between these supported versions.</summary>
    bool CanPreserve(KdbxVersion source, KdbxVersion target);
}

/// <summary>Non-secret compatibility diagnostic. Locations identify categories, not secret field names.</summary>
public sealed class KdbxCompatibilityIssue
{
    internal KdbxCompatibilityIssue(string code, string severity, string location, KdbxVersion source,
        KdbxVersion target, bool canPreserve, bool canConvert, bool dataLossRisk, string resolution, Guid? ownerUuid = null)
    {
        Code = code; Severity = severity; Location = location; SourceVersion = source; TargetVersion = target;
        CanPreserve = canPreserve; CanConvert = canConvert; DataLossRisk = dataLossRisk; Resolution = resolution; OwnerUuid = ownerUuid;
    }
    /// <summary>Gets the stable diagnostic code.</summary>
    public string Code { get; }
    /// <summary>Gets Info, Warning or Error.</summary>
    public string Severity { get; }
    /// <summary>Gets the non-secret structural category.</summary>
    public string Location { get; }
    /// <summary>Gets the typed owner UUID, when available.</summary>
    public Guid? OwnerUuid { get; }
    /// <summary>Gets the source wire version.</summary>
    public KdbxVersion SourceVersion { get; }
    /// <summary>Gets the selected output wire version.</summary>
    public KdbxVersion TargetVersion { get; }
    /// <summary>Whether the diagnosed content is retained by this operation.</summary>
    public bool CanPreserve { get; }
    /// <summary>Whether the assessed operation permits conversion for this content.</summary>
    public bool CanConvert { get; }
    /// <summary>Whether the operation could omit content or is blocked by a possible loss.</summary>
    public bool DataLossRisk { get; }
    /// <summary>Gets a non-secret recommended action.</summary>
    public string Resolution { get; }
}
