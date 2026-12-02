namespace KeePassXC.Kdbx;

/// <summary>A detached snapshot of KeePassXC passkey fields, including unknown fields and protection flags.</summary>
/// <remarks>This is storage material, not an authenticator or a WebAuthn validation engine. Values may contain private keys; never log them.</remarks>
public sealed class PasskeyCredential
{
    private const string Prefix = "KPEX_PASSKEY_";
    private readonly Dictionary<string, EntryString> _fields;

    /// <summary>Copies KeePassXC passkey attributes without normalizing encoded identifiers or PEM.</summary>
    /// <param name="fields">Passkey attributes only. Other entry attributes are rejected.</param>
    public PasskeyCredential(IReadOnlyDictionary<string, EntryString> fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        _fields = new(StringComparer.Ordinal);
        foreach (var (key, value) in fields)
        {
            if (!IsField(key) || value is null || value.Value is null) throw new ArgumentException("Invalid passkey field.", nameof(fields));
            _fields.Add(key, Copy(value));
        }
    }

    /// <summary>Gets the relying-party identifier, if present.</summary>
    public string? RelyingParty => Value("RELYING_PARTY");
    /// <summary>Gets the user name, if present.</summary>
    public string? UserName => Value("USERNAME") ?? _fields.GetValueOrDefault("KPXC_PASSKEY_USERNAME")?.Value;
    /// <summary>Gets the original encoded credential identifier.</summary>
    public string? CredentialId => Value("CREDENTIAL_ID");
    /// <summary>Gets the original encoded user handle.</summary>
    public string? UserHandle => Value("USER_HANDLE");
    /// <summary>Gets the original private-key PEM, if present. This is secret material.</summary>
    public string? PrivateKeyPem => Value("PRIVATE_KEY_PEM");
    /// <summary>Gets the original backup eligibility flag, if present.</summary>
    public string? BackupEligible => Value("FLAG_BE");
    /// <summary>Gets the original backup state flag, if present.</summary>
    public string? BackupState => Value("FLAG_BS");
    /// <summary>Checks presence of basic material only; does not validate WebAuthn or key encoding.</summary>
    public bool HasRequiredMaterial => !string.IsNullOrWhiteSpace(RelyingParty) && !string.IsNullOrWhiteSpace(CredentialId) && !string.IsNullOrWhiteSpace(PrivateKeyPem);

    /// <summary>Reads a snapshot without altering or validating the source fields.</summary>
    /// <param name="entry">Source entry.</param>
    /// <returns>The material, or null if no recognized passkey attributes are present.</returns>
    public static PasskeyCredential? Read(Entry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var fields = entry.Strings.Where(pair => IsField(pair.Key)).ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
        return fields.Count == 0 ? null : new PasskeyCredential(fields);
    }

    /// <summary>Returns independent copies of all stored attributes, including flags and future extensions.</summary>
    /// <returns>Secret-bearing fields; do not log or serialize implicitly.</returns>
    public Dictionary<string, EntryString> CopyFields() => _fields.ToDictionary(pair => pair.Key, pair => Copy(pair.Value), StringComparer.Ordinal);

    /// <summary>Merges the snapshot into an entry. Unknown existing attributes are not removed.</summary>
    /// <param name="entry">Destination entry.</param>
    public void WriteTo(Entry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        foreach (var (key, value) in _fields)
        {
            var copy = Copy(value);
            if (key is "KPEX_PASSKEY_CREDENTIAL_ID" or "KPEX_PASSKEY_PRIVATE_KEY_PEM" or "KPEX_PASSKEY_USER_HANDLE" or "KPEX_PASSKEY_GENERATED_USER_ID") copy.Protected = true;
            entry.Strings[key] = copy;
        }
    }

    private string? Value(string suffix) => _fields.GetValueOrDefault(Prefix + suffix)?.Value;
    private static bool IsField(string key) => key.StartsWith(Prefix, StringComparison.Ordinal) || key == "KPXC_PASSKEY_USERNAME";
    private static EntryString Copy(EntryString value) => new() { Value = value.Value, Protected = value.Protected };
}
