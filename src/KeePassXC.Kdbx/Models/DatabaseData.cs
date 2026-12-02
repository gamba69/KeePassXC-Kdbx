namespace KeePassXC.Kdbx;

internal class DatabaseData
{
    public Metadata Metadata { get; }
    public Group RootGroup { get; }
    public List<DeletedObject> DeletedObjects { get; } = [];

    public DatabaseData(Metadata metadata, Group rootGroup)
    {
        Metadata = metadata;
        RootGroup = rootGroup;
    }
}
