using System.Xml;

namespace KeePassXC.Kdbx;

// Apply limits to the forward XML traversal, including all buffered fragments.
internal sealed class GuardedXmlReader(XmlReader reader, KdbxResourceLimits limits, CancellationToken ct) : XmlReader
{
    private int _nodes;
    public override bool Read()
    {
        ct.ThrowIfCancellationRequested();
        if (!reader.Read()) return false;
        if (reader.Depth > limits.MaxXmlDepth || ++_nodes > limits.MaxXmlNodes)
            throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX XML complexity limit exceeded.");
        return true;
    }
    public override bool CanReadValueChunk => reader.CanReadValueChunk;
    public override int ReadValueChunk(char[] buffer, int index, int count)
    {
        ct.ThrowIfCancellationRequested();
        return reader.ReadValueChunk(buffer, index, count);
    }
    public override int AttributeCount => reader.AttributeCount;
    public override string BaseURI => reader.BaseURI;
    public override int Depth => reader.Depth;
    public override bool EOF => reader.EOF;
    public override bool HasValue => reader.HasValue;
    public override string Name => reader.Name;
    public override bool IsDefault => reader.IsDefault;
    public override char QuoteChar => reader.QuoteChar;
    public override XmlSpace XmlSpace => reader.XmlSpace;
    public override string XmlLang => reader.XmlLang;
    public override bool IsEmptyElement => reader.IsEmptyElement;
    public override string LocalName => reader.LocalName;
    public override string NamespaceURI => reader.NamespaceURI;
    public override XmlNameTable NameTable => reader.NameTable;
    public override XmlNodeType NodeType => reader.NodeType;
    public override string Prefix => reader.Prefix;
    public override ReadState ReadState => reader.ReadState;
    public override string Value => reader.Value;
    public override XmlReaderSettings? Settings => reader.Settings;
    public override string? GetAttribute(string name) => reader.GetAttribute(name);
    public override string? GetAttribute(string name, string? namespaceURI) => reader.GetAttribute(name, namespaceURI);
    public override string GetAttribute(int i) => reader.GetAttribute(i);
    public override string? LookupNamespace(string prefix) => reader.LookupNamespace(prefix);
    public override bool MoveToAttribute(string name) => reader.MoveToAttribute(name);
    public override bool MoveToAttribute(string name, string? ns) => reader.MoveToAttribute(name, ns);
    public override void MoveToAttribute(int i) => reader.MoveToAttribute(i);
    public override bool MoveToElement() => reader.MoveToElement();
    public override bool MoveToFirstAttribute() => reader.MoveToFirstAttribute();
    public override bool MoveToNextAttribute() => reader.MoveToNextAttribute();
    public override bool ReadAttributeValue() => reader.ReadAttributeValue();
    public override void ResolveEntity() => throw new NotSupportedException("XML entity resolution is disabled.");
    public override void Close() => reader.Close();
}
