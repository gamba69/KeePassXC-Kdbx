namespace KeePassXC.Kdbx;

/// <summary>An immutable, conditional change to a full database metadata key.
/// An empty string is a value, never a missing key.</summary>
public sealed class KdbxMetadataChange
{
    internal string Key { get; }
    internal string? ExpectedValue { get; }
    internal string? NewValue { get; }

    private KdbxMetadataChange(string key, string? expectedValue, string? newValue)
    {
        ArgumentNullException.ThrowIfNull(key);
        Key = key;
        ExpectedValue = expectedValue;
        NewValue = newValue;
    }

    /// <summary>Adds a key only if it is absent.</summary>
    public static KdbxMetadataChange Add(string key, string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new(key, null, value);
    }

    /// <summary>Replaces a key only if its current value exactly matches the expected value.</summary>
    public static KdbxMetadataChange Replace(string key, string expectedValue, string value)
    {
        ArgumentNullException.ThrowIfNull(expectedValue);
        ArgumentNullException.ThrowIfNull(value);
        return new(key, expectedValue, value);
    }

    /// <summary>Removes a key only if its current value exactly matches the expected value.</summary>
    public static KdbxMetadataChange Remove(string key, string expectedValue)
    {
        ArgumentNullException.ThrowIfNull(expectedValue);
        return new(key, expectedValue, null);
    }
}
