using System.IO.Compression;
using System.Text;
using System.Xml;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed class StreamingMemoryTests
{
    private static KdbxDatabase Create(int major = 3, int minor = 1) => KdbxDatabase.Create("streaming", new KdbxSettings
    {
        Format = major == 3 ? KdbxFormat.Kdbx3 : KdbxFormat.Kdbx4,
        SaveVersionMode = KdbxSaveVersionMode.Explicit,
        TargetVersion = new KdbxVersion((ushort)major, (ushort)minor),
        Kdf = new AesKdf(new byte[32], 16)
    });
    private static ProtectedStream Cipher() => new(ProtectedStreamAlgorithm.Salsa20, new byte[32]);
    private static string Uuid() => Convert.ToBase64String(Guid.NewGuid().ToByteArray());
    private static void ReadLegacy(KdbxDatabase db, string binary, KdbxResourceLimits? limits = null, CancellationToken ct = default)
    {
        string xml = $"<KeePassFile><Meta><Binaries>{binary}</Binaries></Meta><Root><Group><UUID>{Uuid()}</UUID><Entry><UUID>{Uuid()}</UUID><Binary><Key>data</Key><Value Ref='7'/></Binary></Entry></Group></Root></KeePassFile>";
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(xml));
        new KdbxXmlReader(db, Cipher(), false, limits: limits, ct: ct).ReadFrom(stream);
    }
    private static string Encode(byte[] data, bool compress)
    {
        if (!compress) return Convert.ToBase64String(data);
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionMode.Compress, leaveOpen: true)) gzip.Write(data);
        return Convert.ToBase64String(output.ToArray());
    }

    [Theory]
    [InlineData(false, 0)]
    [InlineData(false, 1)]
    [InlineData(false, 6145)]
    [InlineData(true, 0)]
    [InlineData(true, 65537)]
    [InlineData(true, 262147)]
    public void LegacyPoolReadsFragmentedBase64AndWritesAgain(bool compress, int size)
    {
        using var db = Create();
        byte[] data = new byte[size];
        new Random(61).NextBytes(data);
        string encoded = Encode(data, compress);
        int cut = Math.Min(3, encoded.Length);
        string split = encoded[..cut] + "\n<!--split--><![CDATA[" + encoded[cut..] + "]]>";
        ReadLegacy(db, $"<Binary ID='7' Compressed='{compress}'>{split}</Binary>");
        Assert.False(db.HasUnsupportedContent);
        Assert.Equal(data, Assert.Single(Assert.Single(db.RootGroup.Entries).Binaries).Data);
        using var xml = new MemoryStream();
        new KdbxXmlWriter(db, Cipher(), false).WriteTo(xml);
        xml.Position = 0;
        using var copy = Create();
        new KdbxXmlReader(copy, Cipher(), false).ReadFrom(xml);
        Assert.Equal(data, Assert.Single(Assert.Single(copy.RootGroup.Entries).Binaries).Data);
    }

    [Theory]
    [InlineData("A===")]
    [InlineData("AQ=")]
    [InlineData("AQ==AAAA")]
    [InlineData("AQ==<Unexpected/>")]
    [InlineData("AQ==#")]
    public void InvalidLegacyBinaryCannotPublishModel(string value)
    {
        using var db = Create();
        var original = db.RootGroup;
        var error = Record.Exception(() => ReadLegacy(db, $"<Binary ID='7'>{value}</Binary>"));
        Assert.True(error is FormatException or InvalidDataException);
        Assert.Same(original, db.RootGroup);
    }

    [Fact]
    public void LegacyInflateRespectsDecodedBudgetAndCancellation()
    {
        using var db = Create();
        string binary = $"<Binary ID='7' Compressed='True'>{Encode(new byte[65537], true)}</Binary>";
        Assert.Throws<InvalidDataException>(() => ReadLegacy(db, binary, new KdbxResourceLimits { MaxBinaryBytes = 65536 }));
        Assert.ThrowsAny<OperationCanceledException>(() => ReadLegacy(db, binary, ct: new CancellationToken(true)));
        ReadLegacy(db, binary, new KdbxResourceLimits { MaxBinaryBytes = 65537 });
        Assert.Equal(65537, Assert.Single(Assert.Single(db.RootGroup.Entries).Binaries).Data.Length);
    }

    [Fact]
    public void LegacyGzipInputAndDecodedBinaryHaveIndependentLimits()
    {
        byte[] data = [1, 2, 3];
        string encoded = Encode(data, true);
        int compressedLength = Convert.FromBase64String(encoded).Length;
        Assert.True(compressedLength > data.Length);
        string binary = $"<Binary ID='7' Compressed='True'>{encoded}</Binary>";
        using var db = Create();
        var limits = new KdbxResourceLimits { MaxBinaryBytes = data.Length, MaxPayloadBytes = compressedLength };
        // ReadLegacy calls the XML reader directly, isolating the member-level cap
        // from the enclosing file's aggregate payload limit.
        ReadLegacy(db, binary, limits);
        Assert.Equal(data, Assert.Single(Assert.Single(db.RootGroup.Entries).Binaries).Data);
        using var rejected = Create();
        var original = rejected.RootGroup;
        limits.MaxPayloadBytes = compressedLength - 1;
        var error = Assert.Throws<InvalidDataException>(() => ReadLegacy(rejected, binary, limits));
        Assert.True(KdbxFailure.TryClassify(error, out var code));
        Assert.Equal(KdbxErrorCode.ResourceLimit, code);
        Assert.Same(original, rejected.RootGroup);
        limits.MaxPayloadBytes = compressedLength;
        limits.MaxBinaryBytes = data.Length - 1;
        error = Assert.Throws<InvalidDataException>(() => ReadLegacy(rejected, binary, limits));
        Assert.True(KdbxFailure.TryClassify(error, out code));
        Assert.Equal(KdbxErrorCode.ResourceLimit, code);
        Assert.Same(original, rejected.RootGroup);
    }

    [Fact]
    public void BinaryAttributesRemainWriteBarriers()
    {
        using var db = Create();
        ReadLegacy(db, "<Binary ID='7' unknown='opaque'>AQ==</Binary>");
        Assert.True(db.HasUnsupportedContent);
        using var protectedDb = Create();
        Assert.Throws<NotSupportedException>(() => ReadLegacy(protectedDb, "<Binary ID='7' Protected='True'>AQ==</Binary>"));
    }

    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void SharedAndEqualArraysRoundTripWithoutLosingReferences(int major, int minor)
    {
        using var db = Create(major, minor);
        byte[] data = new byte[65539];
        new Random(68).NextBytes(data);
        var entry = new Entry { Title = "streaming", Password = "synthetic" };
        entry.Binaries.Add(new EntryBinary { Name = "a", Data = data });
        entry.Binaries.Add(new EntryBinary { Name = "b", Data = data });
        entry.Binaries.Add(new EntryBinary { Name = "c", Data = data.ToArray() });
        db.RootGroup.AddEntry(entry);
        var writer = new KdbxXmlWriter(db, Cipher(), major == 4);
        Assert.Single(writer.BinaryPool);
        using var encrypted = new MemoryStream();
        new KdbxWriter(db).WriteTo(encrypted);
        encrypted.Position = 0;
        using var key = new CompositeKey("streaming");
        using var opened = new KdbxDatabase(key);
        new KdbxReader(opened).ReadFrom(encrypted);
        var binaries = Assert.Single(opened.RootGroup.Entries).Binaries;
        Assert.Equal(3, binaries.Count);
        Assert.All(binaries, b => Assert.Equal(data, b.Data));
        Assert.Equal("synthetic", Assert.Single(opened.RootGroup.Entries).Password);
    }

    [Fact]
    public void PooledReadHonorsExactLimitAndRejectsExtraByte()
    {
        byte[] data = new byte[65537];
        new Random(71).NextBytes(data);
        using var input = new MemoryStream(data);
        Assert.Equal(data, BoundedInput.ReadToEnd(input, data.Length));
        input.Position = 0;
        Assert.Throws<InvalidDataException>(() => BoundedInput.ReadToEnd(input, data.Length - 1));
        Assert.Empty(BoundedInput.ReadToEnd(Stream.Null, 0));
        Assert.ThrowsAny<OperationCanceledException>(() => BoundedInput.ReadToEnd(Stream.Null, 0, new CancellationToken(true)));
    }

    [Fact]
    public void XmlBinarySpanWriterAndGuardedChunkReadAgree()
    {
        byte[] data = new byte[65539];
        new Random(75).NextBytes(data);
        using var output = new MemoryStream();
        using (var writer = XmlWriter.Create(output, new XmlWriterSettings { CloseOutput = false }))
        {
            writer.WriteStartElement("Binary");
            using var binary = new XmlBinaryWriteStream(writer, default);
            binary.Write(data.AsSpan(0, 1));
            binary.Write(data.AsSpan(1));
            writer.WriteEndElement();
        }
        output.Position = 0;
        using var reader = new GuardedXmlReader(XmlReader.Create(output), new KdbxResourceLimits(), default);
        Assert.Equal(XmlNodeType.Element, reader.MoveToContent());
        using var source = new XmlBinaryReadStream(reader, data.Length, default);
        Assert.Equal(data, BoundedInput.ReadToEnd(source, data.Length));
        Assert.Equal(-1, source.ReadByte());
    }
    [Fact]
    public void Base64LimitPaddingAtChunkBoundaryAndDisposedStream()
    {
        // 6143 bytes encode to exactly 8192 characters with terminal padding.
        string encoded = Convert.ToBase64String(new byte[6143]);
        using var reader = new GuardedXmlReader(XmlReader.Create(new StringReader($"<Binary>{encoded}AQ==</Binary>")), new KdbxResourceLimits(), default);
        reader.MoveToContent();
        using var stream = new XmlBinaryReadStream(reader, 10000, default);
        Assert.Throws<FormatException>(() => BoundedInput.ReadToEnd(stream, 10000));
        stream.Dispose();
        Assert.False(stream.CanRead);
        Assert.Throws<ObjectDisposedException>(() => stream.ReadByte());
        using var second = new GuardedXmlReader(XmlReader.Create(new StringReader("<Binary>AQID</Binary>")), new KdbxResourceLimits(), default);
        second.MoveToContent();
        using var limited = new XmlBinaryReadStream(second, 2, default);
        Assert.Throws<InvalidDataException>(() => limited.ReadByte());
        Assert.Throws<InvalidDataException>(() => BoundedInput.ReadToEnd(Stream.Null, -1));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(6143)]
    [InlineData(6144)]
    [InlineData(65536)]
    public void Base64BatchReadsPreserveWhitespaceFragmentsAndReaderPosition(int readSize)
    {
        byte[] data = new byte[24577];
        new Random(83).NextBytes(data);
        string encoded = Convert.ToBase64String(data);
        // Start with a full contiguous chunk, then split a quartet across XML
        // nodes, and exercise all four allowed whitespace characters.
        string xml = "<Root><Binary>" + encoded[..8192] + " \t\r\n" + encoded[8192..8195]
            + "<!--split--><![CDATA[" + encoded[8195..16384] + "]]>"
            + new string(' ', 8192) + string.Join(" \t\r\n", Enumerable.Range(0, (encoded.Length - 16384 + 75) / 76)
                .Select(i => encoded.Substring(16384 + i * 76, Math.Min(76, encoded.Length - 16384 - i * 76))))
            + " \n</Binary><Next/></Root>";
        using var reader = new GuardedXmlReader(XmlReader.Create(new StringReader(xml)), new KdbxResourceLimits(), default);
        reader.MoveToContent();
        Assert.True(reader.Read());
        using var binary = new XmlBinaryReadStream(reader, data.Length, default);
        using var result = new MemoryStream();
        byte[] buffer = new byte[readSize];
        Assert.Equal(0, binary.Read(Span<byte>.Empty));
        int count;
        while ((count = binary.Read(buffer, 0, buffer.Length)) != 0) result.Write(buffer, 0, count);
        Assert.Equal(data, result.ToArray());
        Assert.Equal(0, binary.Read(buffer, 0, buffer.Length));
        Assert.Equal("Next", reader.Name);
    }

    [Theory]
    [InlineData("AQ==")]
    [InlineData("AQ=")]
    [InlineData("AQ==#")]
    [InlineData("\u00A0")]
    public void Base64BatchRejectsInvalidTailAfterTerminalPadding(string tail)
    {
        string padded = Convert.ToBase64String(new byte[6143]);
        using var reader = new GuardedXmlReader(XmlReader.Create(new StringReader($"<Binary>{padded} \n<!--split--><![CDATA[{tail}]]></Binary>")), new KdbxResourceLimits(), default);
        reader.MoveToContent();
        using var binary = new XmlBinaryReadStream(reader, 10000, default);
        byte[] buffer = new byte[8192];
        Assert.Equal(6143, binary.Read(buffer));
        Assert.Throws<FormatException>(() => binary.Read(buffer));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void DirectBase64ReadWipesFailedDecodeDestination(bool budgetFailure)
    {
        // The invalid symbol is in a later quartet of a full contiguous block.
        string encoded = new string('A', 8192);
        if (!budgetFailure) encoded = encoded[..^1] + "#";
        using var reader = new GuardedXmlReader(XmlReader.Create(new StringReader($"<Binary>{encoded}</Binary>")), new KdbxResourceLimits(), default);
        reader.MoveToContent();
        using var binary = new XmlBinaryReadStream(reader, budgetFailure ? 6143 : 6144, default);
        byte[] destination = Enumerable.Repeat((byte)0xAB, 8192).ToArray();
        if (budgetFailure) Assert.Throws<InvalidDataException>(() => binary.Read(destination));
        else Assert.Throws<FormatException>(() => binary.Read(destination));
        Assert.Equal(new byte[6144], destination[..6144]);
        Assert.All(destination[6144..], b => Assert.Equal((byte)0xAB, b));
    }

    [Fact]
    public void Base64BatchesCheckCancellationAndGuardedXmlNodeBudget()
    {
        string encoded = new string('A', 8192);
        using var cancellation = new CancellationTokenSource();
        using var reader = new GuardedXmlReader(XmlReader.Create(new StringReader($"<Binary>{encoded}{encoded}</Binary>")), new KdbxResourceLimits(), cancellation.Token);
        reader.MoveToContent();
        using var binary = new XmlBinaryReadStream(reader, 12288, cancellation.Token);
        byte[] buffer = new byte[6144];
        Assert.Equal(buffer.Length, binary.Read(buffer));
        cancellation.Cancel();
        Assert.ThrowsAny<OperationCanceledException>(() => binary.Read(buffer));

        using var guarded = new GuardedXmlReader(XmlReader.Create(new StringReader($"<Binary>{encoded}<!--split-->{encoded}</Binary>")), new KdbxResourceLimits { MaxXmlNodes = 2 }, default);
        guarded.MoveToContent();
        using var limited = new XmlBinaryReadStream(guarded, 12288, default);
        Assert.Equal(buffer.Length, limited.Read(buffer));
        Assert.Throws<InvalidDataException>(() => limited.Read(buffer));
    }

    [Fact]
    public void EmptyLegacyPoolIsPreservedInSameVersion()
    {
        using var db = Create();
        using var input = new MemoryStream(Encoding.UTF8.GetBytes($"<KeePassFile><Meta><Binaries/></Meta><Root><Group><UUID>{Uuid()}</UUID></Group></Root></KeePassFile>"));
        new KdbxXmlReader(db, Cipher(), false).ReadFrom(input);
        using var output = new MemoryStream();
        new KdbxXmlWriter(db, Cipher(), false).WriteTo(output);
        output.Position = 0;
        Assert.NotNull(System.Xml.Linq.XElement.Load(output).Element("Meta")?.Element("Binaries"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PooledBlocksRespectLogicalSizeAndDisposal(bool authenticated)
    {
        var limits = new KdbxResourceLimits { MaxBlockBytes = 33 };
        byte[]? key = authenticated ? new byte[64] : null;
        byte[] data = new byte[69];
        new Random(77).NextBytes(data);
        using var encoded = new MemoryStream();
        using (var writer = new BlockWriteStream(encoded, key, limits, default))
        {
            writer.Write(data);
            writer.Complete();
            writer.Dispose();
            Assert.False(writer.CanWrite);
            Assert.Throws<ObjectDisposedException>(() => writer.WriteByte(0));
        }
        encoded.Position = 0;
        using var reader = new BlockReadStream(encoded, key, limits, default);
        Assert.Equal(data, BoundedInput.ReadToEnd(reader, data.Length));
        reader.RequireEnd();
        reader.Dispose();
        Assert.False(reader.CanRead);
        Assert.Throws<ObjectDisposedException>(() => reader.ReadByte());
    }

}
