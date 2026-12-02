using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

// Exercise failure contracts directly, independently of the database round-trip tests.
[Collection("Resource admission")]
public sealed class CoverageBoundaryTests
{
    [Theory]
    [InlineData(CipherAlgorithm.ChaCha20)]
    [InlineData(CipherAlgorithm.Twofish256Cbc)]
    public void CipherStreamContractsAndEmptyBuffers(CipherAlgorithm algorithm)
    {
        var cipher = new SymmetricCipher(algorithm, new byte[32], new byte[algorithm == CipherAlgorithm.ChaCha20 ? 12 : 16]);
        using var encoded = new MemoryStream();
        using (var writer = cipher.CreateEncryptingStream(encoded))
        {
            Assert.True(writer.CanWrite);
            Assert.False(writer.CanSeek);
            Assert.Throws<NotSupportedException>(() => writer.Length);
            Assert.Throws<NotSupportedException>(() => writer.Position);
            Assert.Throws<NotSupportedException>(() => { writer.Position = 0; });
            Assert.Throws<NotSupportedException>(() => writer.Seek(0, SeekOrigin.Begin));
            Assert.Throws<NotSupportedException>(() => writer.SetLength(0));
            writer.Write(ReadOnlySpan<byte>.Empty);
            writer.Write(new byte[] { 1, 2, 3 });
            writer.Flush();
            if (algorithm == CipherAlgorithm.Twofish256Cbc)
            {
                Assert.False(writer.CanRead);
                Assert.Throws<NotSupportedException>(() => writer.Read(new byte[1], 0, 1));
            }
        }
        using var input = new MemoryStream(encoded.ToArray());
        using var reader = cipher.CreateDecryptingStream(input);
        Assert.True(reader.CanRead);
        Assert.False(reader.CanSeek);
        Assert.Equal(0, reader.Read(Span<byte>.Empty));
        Assert.Equal(0, reader.Read(new byte[1], 0, 0));
        if (algorithm == CipherAlgorithm.Twofish256Cbc)
        {
            Assert.False(reader.CanWrite);
            Assert.Throws<NotSupportedException>(() => reader.Write(new byte[1], 0, 1));
        }
        var result = new byte[3];
        reader.ReadExactly(result);
        Assert.Equal(new byte[] { 1, 2, 3 }, result);
        Assert.Equal(-1, reader.ReadByte());
        reader.Dispose();
        Assert.False(reader.CanRead);
        Assert.False(reader.CanWrite);
        Assert.Throws<ObjectDisposedException>(() => reader.Read(new byte[1], 0, 1));
        reader.Dispose();
    }

    [Fact]
    public void TwofishRejectsInvalidPaddingDeterministically()
    {
        using var encoded = new MemoryStream();
        var cipher = new SymmetricCipher(CipherAlgorithm.Twofish256Cbc, new byte[32], new byte[16]);
        using (cipher.CreateEncryptingStream(encoded)) { }
        // Empty plaintext encrypts to a single block of 16 padding bytes. CBC XOR
        // with this changed IV forces the final padding byte to 17, which is invalid.
        byte[] wrongIv = new byte[16];
        wrongIv[^1] = 1;
        var wrongCipher = new SymmetricCipher(CipherAlgorithm.Twofish256Cbc, new byte[32], wrongIv);
        using var reader = wrongCipher.CreateDecryptingStream(new MemoryStream(encoded.ToArray()));
        Assert.Throws<CryptographicException>(() => reader.Read(new byte[32], 0, 32));
    }

    [Fact]
    public void UnsupportedCipherIdentifiersAreRejected()
    {
        Assert.Throws<NotSupportedException>(() => SymmetricCipher.FromUuid(Guid.Empty));
        Assert.Throws<NotSupportedException>(() => SymmetricCipher.UuidFromAlgorithm((CipherAlgorithm)999));
        var cipher = new SymmetricCipher((CipherAlgorithm)999, new byte[32], new byte[16]);
        using var stream = new MemoryStream();
        Assert.Throws<NotSupportedException>(() => cipher.CreateEncryptingStream(stream));
    }

    [Fact]
    public void TwofishWriteFailureDoesNotEmitPaddingOnDispose()
    {
        using var target = new RejectingWriteStream();
        var cipher = new SymmetricCipher(CipherAlgorithm.Twofish256Cbc, new byte[32], new byte[16]);
        using (var writer = cipher.CreateEncryptingStream(target))
            Assert.Throws<IOException>(() => writer.Write(new byte[64], 0, 64));
        Assert.Equal(1, target.Attempts);
    }

    private sealed class RejectingWriteStream : MemoryStream
    {
        internal int Attempts { get; private set; }
        public override void Write(byte[] buffer, int offset, int count)
        {
            Attempts++;
            throw new IOException("Synthetic write failure.");
        }
    }

    [Fact]
    public void BoundedInputRejectsShortNonSeekableInputAndOversizedCopy()
    {
        using var shortInput = new BudgetReadStream(new MemoryStream(new byte[] { 1, 2 }), 8, default);
        using var reader = new BinaryReader(shortInput);
        Assert.Throws<EndOfStreamException>(() => BoundedInput.ReadExactly(reader, 3, 8));
        Assert.Throws<InvalidDataException>(() => BoundedInput.ReadExactly(reader, -1, 8));
        using var source = new MemoryStream(new byte[] { 1, 2, 3 });
        using var destination = new MemoryStream();
        Assert.Throws<InvalidDataException>(() => BoundedInput.Copy(source, destination, 2));
        Assert.Equal(0, destination.Length);
        source.Position = 0;
        BoundedInput.Copy(source, destination, 3);
        Assert.Equal(new byte[] { 1, 2, 3 }, destination.ToArray());
        Assert.ThrowsAny<OperationCanceledException>(() => BoundedInput.Copy(source, destination, 3, new CancellationToken(true)));
    }

    [Fact]
    public void SensitiveMemoryStreamClearsOwnedCapacity()
    {
        using var stream = new SensitiveMemoryStream();
        stream.Write(new byte[] { 1, 2, 3, 4 });
        byte[] buffer = stream.GetBuffer();
        Assert.Equal((byte)4, buffer[3]);
        stream.SetLength(1);
        stream.Dispose();
        Assert.All(buffer, value => Assert.Equal((byte)0, value));
    }

    [Fact]
    public void FingerprintChecksLimitsCancellationAndMissingPaths()
    {
        using var stream = new MemoryStream(new byte[] { 1, 2, 3 });
        var progress = new List<long>();
        byte[] hash = FileFingerprint.Compute(stream, 3, default, progress.Add);
        Assert.Equal(SHA256.HashData(new byte[] { 1, 2, 3 }), hash);
        Assert.Equal(3L, Assert.Single(progress));
        stream.Position = 0;
        Assert.Throws<InvalidDataException>(() => FileFingerprint.Compute(stream, 2, default));
        Assert.ThrowsAny<OperationCanceledException>(() => FileFingerprint.Compute(stream, 3, new CancellationToken(true)));
        string directory = Directory.CreateTempSubdirectory("kdbx-fingerprint-").FullName;
        try
        {
            string path = Path.Combine(directory, "missing.kdbx");
            Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() => FileFingerprint.RequireMatch(path, hash, 3, default)).Code);
            Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() => FileFingerprint.RequireMatch(Path.Combine(directory, "missing", "vault.kdbx"), hash, 3, default)).Code);
            File.WriteAllBytes(path, new byte[] { 1, 2, 3 });
            FileFingerprint.RequireMatch(path, hash, 3, default);
            File.WriteAllBytes(path, new byte[] { 1, 2, 4 });
            Assert.Equal(KdbxErrorCode.Conflict, Assert.Throws<KdbxException>(() => FileFingerprint.RequireMatch(path, hash, 3, default)).Code);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public void BudgetStreamsHonorExactBoundaryAndLeaveUnderlyingStreamsOpen()
    {
        using var output = new MemoryStream();
        var progress = new List<long>();
        using (var writer = new BudgetWriteStream(output, 3, default, progress.Add))
        {
            Assert.False(writer.CanRead);
            Assert.True(writer.CanWrite);
            Assert.False(writer.CanSeek);
            Assert.Throws<NotSupportedException>(() => writer.Length);
            Assert.Throws<NotSupportedException>(() => writer.Position);
            Assert.Throws<NotSupportedException>(() => { writer.Position = 0; });
            Assert.Throws<NotSupportedException>(() => writer.Seek(0, SeekOrigin.Begin));
            Assert.Throws<NotSupportedException>(() => writer.SetLength(0));
            Assert.Throws<NotSupportedException>(() => writer.Read(new byte[1], 0, 1));
            writer.Write(new byte[] { 1, 2, 3 }, 0, 3);
            writer.Flush();
            Assert.Throws<InvalidDataException>(() => writer.WriteByte(4));
        }
        Assert.Equal(3L, Assert.Single(progress));
        Assert.Equal(new byte[] { 1, 2, 3 }, output.ToArray());
        output.Position = 0;
        using (var reader = new BudgetReadStream(output, 3, default))
        {
            Assert.True(reader.CanRead);
            Assert.False(reader.CanWrite);
            Assert.Throws<NotSupportedException>(() => reader.Write(new byte[1], 0, 1));
            Assert.Equal(0, reader.Read(Span<byte>.Empty));
            var data = new byte[3];
            reader.ReadExactly(data);
            Assert.Equal(new byte[] { 1, 2, 3 }, data);
            Assert.Equal(-1, reader.ReadByte());
            reader.Flush();
        }
        output.Position = 0;
        using var limited = new BudgetReadStream(output, 2, default);
        Assert.Throws<InvalidDataException>(() => limited.Read(new byte[3], 0, 3));
    }

    [Fact]
    public void TextBudgetCountsAllWriteOverloads()
    {
        using var target = new StringWriter();
        using var writer = new BudgetTextWriter(target, 5, default);
        Assert.Equal(target.Encoding, writer.Encoding);
        writer.Write('a');
        writer.Write(new[] { 'b', 'c' }, 0, 2);
        writer.Write((string?)null);
        writer.Write("d");
        writer.Write("e".AsSpan());
        writer.Flush();
        Assert.Equal("abcde", target.ToString());
        Assert.Throws<InvalidDataException>(() => writer.Write('f'));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BlockStreamsRejectPrematureCompletionAndTrailingData(bool v4)
    {
        byte[]? key = v4 ? new byte[64] : null;
        var limits = new KdbxResourceLimits { MaxBlockBytes = 4, MaxBlocks = 4 };
        using var target = new MemoryStream();
        using (var writer = new BlockWriteStream(target, key, limits, default))
        {
            Assert.True(writer.CanWrite);
            Assert.False(writer.CanRead);
            writer.Write(new byte[] { 1, 2, 3 }, 0, 3);
            writer.Flush();
            writer.Complete();
            Assert.False(writer.CanWrite);
            Assert.Throws<InvalidOperationException>(() => writer.Complete());
            Assert.Throws<InvalidOperationException>(() => writer.WriteByte(0));
        }
        byte[] encoded = target.ToArray();
        using (var reader = new BlockReadStream(new MemoryStream(encoded), key, limits, default))
        {
            Assert.True(reader.CanRead);
            Assert.False(reader.CanWrite);
            Assert.Equal(0, reader.Read(Span<byte>.Empty));
            Assert.Throws<InvalidDataException>(() => reader.RequireEnd());
        }
        using (var reader = new BlockReadStream(new MemoryStream(encoded.Concat(new byte[] { 0 }).ToArray()), key, limits, default))
            Assert.Throws<InvalidDataException>(() => reader.CopyTo(Stream.Null));
        using (var reader = new BlockReadStream(new MemoryStream(encoded), key, new KdbxResourceLimits { MaxBlocks = 1 }, default))
            Assert.Throws<InvalidDataException>(() => reader.CopyTo(Stream.Null));
        using (var reader = new BlockReadStream(new MemoryStream(encoded), key, new KdbxResourceLimits { MaxBlockBytes = 2 }, default))
            Assert.Throws<InvalidDataException>(() => reader.CopyTo(Stream.Null));
        using var limited = new BlockWriteStream(Stream.Null, key, new KdbxResourceLimits { MaxFileBytes = 2, MaxPayloadBytes = 2 }, default);
        Assert.Throws<InvalidDataException>(() => limited.Write(new byte[] { 1, 2, 3 }));
    }

    [Fact]
    public void GuardedXmlReaderPreservesAttributeNavigationAndProhibitsEntities()
    {
        using var source = XmlReader.Create(new StringReader("<r xmlns:p='urn:p' xml:lang='en' a='v' p:b='w'><p:c/></r>"), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
        using var reader = new GuardedXmlReader(source, new KdbxResourceLimits(), default);
        Assert.True(reader.Read());
        Assert.Equal("r", reader.Name);
        Assert.Equal("r", reader.LocalName);
        Assert.Equal("", reader.NamespaceURI);
        Assert.Equal("", reader.Prefix);
        Assert.Equal("", reader.BaseURI);
        Assert.False(reader.EOF);
        Assert.False(reader.IsEmptyElement);
        Assert.False(reader.HasValue);
        Assert.Equal(ReadState.Interactive, reader.ReadState);
        Assert.Equal(XmlNodeType.Element, reader.NodeType);
        Assert.Equal(XmlSpace.None, reader.XmlSpace);
        Assert.Equal("en", reader.XmlLang);
        Assert.NotNull(reader.Settings);
        Assert.Same(source.NameTable, reader.NameTable);
        Assert.Equal(4, reader.AttributeCount);
        Assert.Equal("urn:p", reader.LookupNamespace("p"));
        Assert.Equal("v", reader.GetAttribute("a"));
        Assert.Equal("w", reader.GetAttribute("b", "urn:p"));
        Assert.Equal("urn:p", reader.GetAttribute(0));
        Assert.True(reader.MoveToAttribute("a"));
        Assert.Equal("v", reader.Value);
        Assert.False(reader.IsDefault);
        Assert.Equal(source.QuoteChar, reader.QuoteChar);
        Assert.True(reader.ReadAttributeValue());
        Assert.True(reader.HasValue);
        Assert.True(reader.MoveToElement());
        Assert.True(reader.MoveToAttribute("b", "urn:p"));
        Assert.True(reader.MoveToElement());
        reader.MoveToAttribute(0);
        Assert.True(reader.MoveToElement());
        Assert.True(reader.MoveToFirstAttribute());
        Assert.True(reader.MoveToNextAttribute());
        Assert.True(reader.MoveToElement());
        Assert.Throws<NotSupportedException>(() => reader.ResolveEntity());
        Assert.True(reader.Read());
        Assert.True(reader.IsEmptyElement);
        Assert.Equal("p:c", reader.Name);
        Assert.Equal(1, reader.Depth);
        reader.Close();
        Assert.Equal(ReadState.Closed, source.ReadState);
    }

    [Theory]
    [InlineData("<KeePassFile><Meta><DatabaseName>a</DatabaseName><DatabaseName>b</DatabaseName></Meta></KeePassFile>", false)]
    [InlineData("<KeePassFile><Root><Group><Group/><Entry/><Future/></Group></Root></KeePassFile>", false)]
    [InlineData("<KeePassFile><Meta><Binaries/></Meta></KeePassFile>", true)]
    [InlineData("<KeePassFile><Meta><CustomIcons><Icon/></CustomIcons></Meta></KeePassFile>", true)]
    [InlineData("<KeePassFile><Root><Group><Entry><String><Key>a</Key></String></Entry></Group></Root></KeePassFile>", true)]
    [InlineData("<KeePassFile><Root><Group><Entry><Binary><Key>a</Key><Value Ref='0'>extra</Value></Binary></Entry></Group></Root></KeePassFile>", true)]
    [InlineData("<KeePassFile><Root><Group><Times><CreationTime>AAAA</CreationTime></Times></Group></Root></KeePassFile>", true)]
    [InlineData("<KeePassFile><Root><Group><UUID>AAAA</UUID></Group></Root></KeePassFile>", true)]
    [InlineData("<KeePassFile><Meta><HistoryMaxSize>x</HistoryMaxSize></Meta></KeePassFile>", true)]
    [InlineData("<KeePassFile><Meta><HistoryMaxItems>x</HistoryMaxItems></Meta></KeePassFile>", true)]
    [InlineData("<KeePassFile><Meta><RecycleBinEnabled>maybe</RecycleBinEnabled></Meta></KeePassFile>", true)]
    [InlineData("<KeePassFile><Root><Group><Entry><String><Key>a</Key><Value Protected='maybe'/></String></Entry></Group></Root></KeePassFile>", true)]
    [InlineData("<KeePassFile><Meta>unexpected text</Meta></KeePassFile>", true)]
    [InlineData("<KeePassFile xmlns='urn:unknown'/>", true)]
    public void LossGuardRejectsUnrepresentableXml(string xml, bool v4) =>
        Assert.True(XmlLossGuard.HasUnsupportedContent(XElement.Parse(xml), v4, default));

    [Fact]
    public void ClassificationRetainsWrappedFailuresAndDoesNotClassifyIoOrCancellation()
    {
        var marked = KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "synthetic");
        Assert.True(KdbxFailure.TryClassify(new XmlException("wrapped", new InvalidOperationException("wrapper", marked)), out var code));
        Assert.Equal(KdbxErrorCode.ResourceLimit, code);
        Assert.True(KdbxFailure.TryClassify(KdbxFailure.MissingCredential(), out code));
        Assert.Equal(KdbxErrorCode.Credential, code);
        Assert.True(KdbxFailure.TryClassify(new DecoderFallbackException(), out code));
        Assert.Equal(KdbxErrorCode.Format, code);
        Assert.True(KdbxFailure.TryClassify(new Org.BouncyCastle.Crypto.DataLengthException("synthetic"), out code));
        Assert.Equal(KdbxErrorCode.Format, code);
        Assert.True(KdbxFailure.TryClassify(new Org.BouncyCastle.Crypto.InvalidCipherTextException("synthetic"), out code));
        Assert.Equal(KdbxErrorCode.Authentication, code);
        Assert.False(KdbxFailure.TryClassify(new IOException(), out _));
        Assert.False(KdbxFailure.TryClassify(new OperationCanceledException(), out _));
        Assert.False(KdbxFailure.TryClassify(new KdbxException(KdbxErrorCode.Conflict), out _));
    }

    [Theory]
    [InlineData(0, 1, 1, 1)]
    [InlineData(1, 0, 1, 1)]
    [InlineData(1, 1, 0, 1)]
    [InlineData(1, 1, 1, -1)]
    public void AdmissionRejectsInvalidConfiguration(int operations, int kdfs, int memory, int queued) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => KdbxConcurrency.Configure(operations, kdfs, memory, queued));
}
