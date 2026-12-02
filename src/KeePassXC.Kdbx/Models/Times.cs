using System;

namespace KeePassXC.Kdbx;

/// <summary>
/// Represents creation, access, modification, expiration, and location timestamps for a KDBX item.
/// </summary>
public class Times
{
    /// <summary>
    /// Initializes an empty timestamp set.
    /// </summary>
    public Times() { }

    // Null means all fields are explicitly present (new objects retain legacy behavior).
    internal HashSet<string>? PresentFields { get; set; }
    internal bool ContainerAbsent { get; set; }
    private void Touch(string field) { PresentFields?.Add(field); ContainerAbsent = false; }

    /// <summary>
    /// Gets or sets the creation time.
    /// </summary>
    public DateTime CreationTime { get => _creationTime; set { _creationTime = value; Touch("CreationTime"); } }
    private DateTime _creationTime;

    /// <summary>
    /// Gets or sets the last modification time.
    /// </summary>
    public DateTime LastModificationTime { get => _lastModificationTime; set { _lastModificationTime = value; Touch("LastModificationTime"); } }
    private DateTime _lastModificationTime;

    /// <summary>
    /// Gets or sets the last access time.
    /// </summary>
    public DateTime LastAccessTime { get => _lastAccessTime; set { _lastAccessTime = value; Touch("LastAccessTime"); } }
    private DateTime _lastAccessTime;

    /// <summary>
    /// Gets or sets the expiration time.
    /// </summary>
    public DateTime ExpiryTime { get => _expiryTime; set { _expiryTime = value; Touch("ExpiryTime"); } }
    private DateTime _expiryTime;

    /// <summary>
    /// Gets or sets a value indicating whether the item expires.
    /// </summary>
    public bool Expires { get => _expires; set { _expires = value; Touch("Expires"); } }
    private bool _expires;

    /// <summary>
    /// Gets or sets the usage count through the legacy signed 32-bit API.
    /// </summary>
    /// <remarks>Use UsageCount64 for values outside the signed 32-bit range.</remarks>
    public int UsageCount { get => checked((int)UsageCount64); set => UsageCount64 = checked((ulong)value); }

    /// <summary>Gets or sets the complete unsigned 64-bit KDBX usage counter.</summary>
    public ulong UsageCount64 { get => _usageCount64; set { _usageCount64 = value; Touch("UsageCount"); } }
    private ulong _usageCount64;

    /// <summary>
    /// Gets or sets the time at which the item was last moved.
    /// </summary>
    public DateTime LocationChanged { get => _locationChanged; set { _locationChanged = value; Touch("LocationChanged"); } }
    private DateTime _locationChanged;

    /// <summary>
    /// Creates timestamps initialized with the current UTC time for creation and modification.
    /// </summary>
    /// <returns>The initialized timestamps.</returns>
    public static Times Create()
    {
        var now = UtcNowSeconds();
        return new Times
        {
            CreationTime = now,
            LastModificationTime = now,
        };
    }

    internal static DateTime UtcNowSeconds()
    {
        var now = DateTime.UtcNow;
        return new DateTime(now.Ticks - now.Ticks % TimeSpan.TicksPerSecond, DateTimeKind.Utc);
    }

    /// <summary>
    /// Creates a copy of this timestamp set.
    /// </summary>
    /// <returns>The copied timestamps.</returns>
    public Times Clone() => new()
    {
        CreationTime = this.CreationTime,
        LastModificationTime = this.LastModificationTime,
        LastAccessTime = this.LastAccessTime,
        ExpiryTime = this.ExpiryTime,
        Expires = this.Expires,
        UsageCount64 = this.UsageCount64,
        LocationChanged = this.LocationChanged,
        PresentFields = this.PresentFields is null ? null : new HashSet<string>(this.PresentFields, StringComparer.Ordinal),
        ContainerAbsent = this.ContainerAbsent,
    };

}
