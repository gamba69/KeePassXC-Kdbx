using System;
using System.Collections.Generic;

namespace KeePassXC.Kdbx;

/// <summary>
/// Represents database-wide KDBX metadata.
/// </summary>
public class Metadata
{
    /// <summary>Gets or sets the optional KDBX Generator value.</summary>
    public string? Generator { get; set; }

    /// <summary>Gets or sets the optional KDBX SettingsChanged value.</summary>
    public DateTime? SettingsChanged { get; set; }

    /// <summary>Gets or sets the optional KDBX DatabaseNameChanged value.</summary>
    public DateTime? NameChanged { get; set; }

    /// <summary>Gets or sets the optional KDBX DatabaseDescriptionChanged value.</summary>
    public DateTime? DescriptionChanged { get; set; }

    /// <summary>Gets or sets the optional KDBX DefaultUserNameChanged value.</summary>
    public DateTime? DefaultUserNameChanged { get; set; }

    /// <summary>Gets or sets the optional KDBX MaintenanceHistoryDays value.</summary>
    public int? MaintenanceHistoryDays
    {
        get => MaintenanceHistoryDays32 is { } value ? checked((int)value) : null;
        set => MaintenanceHistoryDays32 = value is { } days ? checked((uint)days) : null;
    }

    /// <summary>Gets or sets the complete optional unsigned 32-bit maintenance history interval.</summary>
    public uint? MaintenanceHistoryDays32 { get; set; }

    /// <summary>Gets or sets the optional KDBX Color value.</summary>
    public string? Color { get; set; }

    /// <summary>Gets or sets the optional KDBX MasterKeyChanged value.</summary>
    public DateTime? MasterKeyChanged { get; set; }

    /// <summary>Gets or sets the optional KDBX MasterKeyChangeRec value.</summary>
    public long? MasterKeyChangeRec { get; set; }

    /// <summary>Gets or sets the optional KDBX MasterKeyChangeForce value.</summary>
    public long? MasterKeyChangeForce { get; set; }

    /// <summary>Gets or sets the optional KDBX MasterKeyChangeForceOnce value.</summary>
    public bool? MasterKeyChangeForceOnce { get; set; }

    /// <summary>Gets or sets the optional KDBX RecycleBinChanged value.</summary>
    public DateTime? RecycleBinChanged { get; set; }

    /// <summary>Gets or sets the optional KDBX EntryTemplatesGroup value.</summary>
    public Guid? EntryTemplatesGroup { get; set; }

    /// <summary>Gets or sets the optional KDBX EntryTemplatesGroupChanged value.</summary>
    public DateTime? EntryTemplatesGroupChanged { get; set; }

    /// <summary>Gets or sets the optional KDBX LastSelectedGroup value.</summary>
    public Guid? LastSelectedGroup { get; set; }

    /// <summary>Gets or sets the optional KDBX LastTopVisibleGroup value.</summary>
    public Guid? LastTopVisibleGroup { get; set; }

    /// <summary>Gets or sets the optional KDBX ProtectTitle value.</summary>
    public bool? ProtectTitle { get; set; }

    /// <summary>Gets or sets the optional KDBX ProtectUserName value.</summary>
    public bool? ProtectUserName { get; set; }

    /// <summary>Gets or sets the optional KDBX ProtectURL value.</summary>
    public bool? ProtectUrl { get; set; }

    /// <summary>Gets or sets the optional KDBX ProtectNotes value.</summary>
    public bool? ProtectNotes { get; set; }

    /// <summary>Gets or sets the encrypted custom data items.</summary>
    public List<CustomDataItem> CustomData { get; set; } = [];

    /// <summary>
    /// Initializes database metadata with default history and recycle-bin settings.
    /// </summary>
    public Metadata() { }

    /// <summary>
    /// Gets or sets the database name.
    /// </summary>
    public string Name { get; set; } = "";

    /// <summary>
    /// Gets or sets the database description.
    /// </summary>
    public string Description { get; set; } = "";

    /// <summary>
    /// Gets or sets the default user name for new entries.
    /// </summary>
    public string DefaultUserName { get; set; } = "";

    /// <summary>
    /// Gets or sets a value indicating whether the recycle bin is enabled.
    /// </summary>
    public bool RecycleBinEnabled { get; set; } = true;

    /// <summary>
    /// Gets or sets the identifier of the recycle-bin group.
    /// </summary>
    public Guid RecycleBinUuid { get; set; }

    /// <summary>
    /// Gets or sets the maximum number of history items retained per entry.
    /// </summary>
    public int HistoryMaxItems { get; set; } = 10;

    /// <summary>
    /// Gets or sets the maximum history size, in bytes.
    /// </summary>
    public long HistoryMaxSize { get; set; } = 6_291_456;

    /// <summary>
    /// Gets or sets a value indicating whether password fields are protected in the KDBX XML.
    /// </summary>
    public bool ProtectPassword { get; set; } = true;

    /// <summary>
    /// Gets or sets the custom icons stored by the database.
    /// </summary>
    public List<CustomIcon> CustomIcons { get; set; } = [];
}
