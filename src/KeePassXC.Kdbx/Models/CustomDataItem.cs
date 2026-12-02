namespace KeePassXC.Kdbx;

/// <summary>Represents an encrypted XML custom data item.</summary>
public sealed class CustomDataItem
{
    /// <summary>Creates a custom data item.</summary>
    public CustomDataItem() { }
    /// <summary>Gets or sets the case-sensitive item key.</summary>
    public string Key { get; set; } = "";
    /// <summary>Gets or sets the item value.</summary>
    public string Value { get; set; } = "";
    /// <summary>Gets or sets the optional KDBX 4.1 metadata modification time.</summary>
    public DateTime? LastModificationTime { get; set; }
    internal CustomDataItem Copy() => new() { Key = Key, Value = Value, LastModificationTime = LastModificationTime };
}

/// <summary>Represents a deletion tombstone stored in the database root.</summary>
public sealed class DeletedObject
{
    /// <summary>Creates a deletion tombstone.</summary>
    public DeletedObject() { }
    /// <summary>Gets or sets the deleted object's identifier.</summary>
    public Guid Uuid { get; set; }
    /// <summary>Gets or sets the deletion timestamp.</summary>
    public DateTime DeletionTime { get; set; }
}
