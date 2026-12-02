namespace KeePassXC.Kdbx;

internal class DatabaseData
{
    public Metadata Metadata { get; }
    public Group RootGroup { get; }
    public List<DeletedObject> DeletedObjects { get; } = [];
    internal PreservedContent Preserved { get; set; } = new();

    public DatabaseData(Metadata metadata, Group rootGroup)
    {
        Metadata = metadata;
        RootGroup = rootGroup;
    }
}
