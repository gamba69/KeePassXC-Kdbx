using System.Xml;
using System.Xml.Linq;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

[Collection("Resource admission")]
public sealed class CoverageReserveTests
{
    private static KdbxDatabase Create() => KdbxDatabase.Create("synthetic-test-password",
        new KdbxSettings { Kdf = new AesKdf(new byte[32], 2) });

    [Theory]
    [InlineData("memory")]
    [InlineData("iterations")]
    [InlineData("parallelism")]
    [InlineData("work")]
    [InlineData("file")]
    [InlineData("payload")]
    [InlineData("block")]
    [InlineData("blocks")]
    [InlineData("depth-low")]
    [InlineData("depth-high")]
    [InlineData("characters")]
    [InlineData("nodes")]
    [InlineData("binaries")]
    [InlineData("binary-bytes")]
    public void InvalidResourcePolicyCannotBeSnapshotted(string field)
    {
        var limits = new KdbxResourceLimits();
        switch (field)
        {
            case "memory": limits.MaxArgon2MemoryKib = 0; break;
            case "iterations": limits.MaxArgon2Iterations = 0; break;
            case "parallelism": limits.MaxArgon2Parallelism = 0; break;
            case "work": limits.MaxArgon2Work = 0; break;
            case "file": limits.MaxFileBytes = 0; break;
            case "payload": limits.MaxPayloadBytes = 0; break;
            case "block": limits.MaxBlockBytes = 0; break;
            case "blocks": limits.MaxBlocks = 0; break;
            case "depth-low": limits.MaxXmlDepth = 0; break;
            case "depth-high": limits.MaxXmlDepth = 257; break;
            case "characters": limits.MaxXmlCharacters = 0; break;
            case "nodes": limits.MaxXmlNodes = 0; break;
            case "binaries": limits.MaxBinaries = 0; break;
            case "binary-bytes": limits.MaxBinaryBytes = 0; break;
            default: throw new InvalidOperationException();
        }
        Assert.Throws<ArgumentOutOfRangeException>(() => limits.Snapshot());
    }

    [Fact]
    public void SnapshotDoesNotShareMutablePolicy()
    {
        var limits = new KdbxResourceLimits { MaxXmlDepth = 256, MaxBinaryBytes = 12 };
        var snapshot = limits.Snapshot();
        limits.MaxBinaryBytes = 1;
        Assert.Equal(12, snapshot.MaxBinaryBytes);
        Assert.Equal(256, snapshot.MaxXmlDepth);
        Assert.NotSame(limits, snapshot);
    }

    [Theory]
    [InlineData("count")]
    [InlineData("bytes")]
    [InlineData("depth")]
    [InlineData("pending")]
    public void ModelLimitsRejectBeforePublishingAndAllowRetry(string limit)
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-reserve-").FullName;
        try
        {
            using var db = Create();
            var entry = new Entry { Title = "test" };
            entry.Binaries.Add(new EntryBinary { Name = "a", Data = new byte[] { 1, 2 } });
            entry.Binaries.Add(new EntryBinary { Name = "b", Data = new byte[] { 3, 4 } });
            db.RootGroup.AddEntry(entry);
            db.RootGroup.AddEntry(new Entry { Title = "second" });
            switch (limit)
            {
                case "count": db.ResourceLimits.MaxBinaries = 1; break;
                case "bytes": db.ResourceLimits.MaxBinaryBytes = 3; break;
                case "depth": db.ResourceLimits.MaxXmlDepth = 2; break;
                case "pending": db.ResourceLimits.MaxXmlNodes = 2; break;
                default: throw new InvalidOperationException();
            }
            string path = Path.Combine(directory, "vault.kdbx");
            Assert.Equal(KdbxErrorCode.ResourceLimit, Assert.Throws<KdbxException>(() => db.SaveAs(path)).Code);
            Assert.Empty(Directory.GetFileSystemEntries(directory));
            db.ResourceLimits = new KdbxResourceLimits();
            db.SaveAs(path);
            using var reopened = KdbxDatabase.Open(path, "synthetic-test-password");
            Assert.Equal(2, reopened.RootGroup.Entries.Count);
            Assert.Equal(2, reopened.RootGroup.Entries[0].Binaries.Count);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BinaryBudgetIncludesIconsAndEveryAttachmentOccurrence(bool distinctProtection)
    {
        using var db = Create();
        byte[] shared = [1, 2, 3];
        db.Metadata.CustomIcons.Add(new CustomIcon { Data = [4, 5] });
        var entry = new Entry();
        entry.Binaries.Add(new EntryBinary { Name = "a", Data = shared });
        entry.Binaries.Add(new EntryBinary { Name = "b", Data = shared, IsProtected = distinctProtection });
        db.RootGroup.AddEntry(entry);
        // Both occurrences materialize independently after reopening, regardless
        // of on-disk deduplication or the caller's shared array.
        var limits = new KdbxResourceLimits { MaxBinaries = 3, MaxBinaryBytes = 8 };
        WriteModelValidation.Validate(db, limits, default);
        limits.MaxBinaryBytes = 7;
        var error = Assert.Throws<InvalidDataException>(() => WriteModelValidation.Validate(db, limits, default));
        Assert.True(KdbxFailure.TryClassify(error, out var code));
        Assert.Equal(KdbxErrorCode.ResourceLimit, code);
        limits.MaxBinaryBytes = 8;
        limits.MaxBinaries = 2;
        error = Assert.Throws<InvalidDataException>(() => WriteModelValidation.Validate(db, limits, default));
        Assert.True(KdbxFailure.TryClassify(error, out code));
        Assert.Equal(KdbxErrorCode.ResourceLimit, code);
    }

    [Theory]
    [InlineData("<KeePassFile><Meta><MemoryProtection><ProtectPassword>True</ProtectPassword></MemoryProtection></Meta><Root><Group/></Root></KeePassFile>", false)]
    [InlineData("<KeePassFile><Root><Group><Entry><String><Key>Title</Key><Value Protected='False'>test</Value></String></Entry></Group></Root></KeePassFile>", false)]
    [InlineData("<KeePassFile><Root><Group unexpected='1'/></Root></KeePassFile>", true)]
    [InlineData("<KeePassFile><Root><Group><Entry><String><Key>Title</Key><Value xmlns:p='urn:x' p:extra='1'/></String></Entry></Group></Root></KeePassFile>", true)]
    [InlineData("<KeePassFile><Meta><MemoryProtection><ProtectPassword>invalid</ProtectPassword></MemoryProtection></Meta></KeePassFile>", true)]
    [InlineData("<KeePassFile><Root><Group><IconID>not-an-int</IconID></Group></Root></KeePassFile>", true)]
    [InlineData("<KeePassFile><Root><Group><Times><UsageCount>bad</UsageCount></Times></Group></Root></KeePassFile>", true)]
    [InlineData("<KeePassFile><Root><Group><Entry><AutoType><Association><Window>x</Window><KeystrokeSequence>y</KeystrokeSequence></Association></AutoType></Entry></Group></Root></KeePassFile>", false)]
    public void XmlLossGuardDistinguishesSupportedAndUnsupportedContent(string xml, bool expected)
    {
        Assert.Equal(expected, XmlLossGuard.HasUnsupportedContent(XElement.Parse(xml), true, default));
    }

    [Fact]
    public void XmlValidationHonorsCancellationBeforeReading()
    {
        var ct = new CancellationToken(true);
        using var source = XmlReader.Create(new StringReader("<r/>"));
        using var guarded = new GuardedXmlReader(source, new KdbxResourceLimits(), ct);
        Assert.ThrowsAny<OperationCanceledException>(() => guarded.Read());
        Assert.Equal(ReadState.Initial, source.ReadState);
        Assert.ThrowsAny<OperationCanceledException>(() => XmlLossGuard.HasUnsupportedContent(XElement.Parse("<KeePassFile/>"), true, ct));
        using var db = Create();
        Assert.ThrowsAny<OperationCanceledException>(() => WriteModelValidation.Validate(db, new KdbxResourceLimits(), ct));
    }

    [Fact]
    public void StreamBudgetsCheckCancellationWithoutTouchingData()
    {
        var ct = new CancellationToken(true);
        using var data = new MemoryStream(new byte[] { 1, 2, 3 });
        using var read = new BudgetReadStream(data, 3, ct);
        Assert.ThrowsAny<OperationCanceledException>(() => read.ReadByte());
        Assert.Equal(0L, data.Position);
        using var output = new MemoryStream();
        using var write = new BudgetWriteStream(output, 3, ct);
        Assert.ThrowsAny<OperationCanceledException>(() => write.WriteByte(1));
        using var blocks = new BlockWriteStream(output, null, new KdbxResourceLimits(), ct);
        Assert.ThrowsAny<OperationCanceledException>(() => blocks.WriteByte(1));
        Assert.ThrowsAny<OperationCanceledException>(() => blocks.Complete());
        using var blockRead = new BlockReadStream(data, null, new KdbxResourceLimits(), ct);
        Assert.ThrowsAny<OperationCanceledException>(() => blockRead.ReadByte());
        Assert.Equal(0L, output.Length);
        using var text = new StringWriter();
        using var budgetText = new BudgetTextWriter(text, 10, ct);
        Assert.ThrowsAny<OperationCanceledException>(() => budgetText.Write("abc"));
        Assert.Equal("", text.ToString());
    }

    [Fact]
    public void LeaveOpenAdapterForwardsBothWriteOverloads()
    {
        using var output = new MemoryStream();
        using (var wrapper = new LeaveOpenWriteStream(output))
        {
            Assert.True(wrapper.CanWrite);
            Assert.False(wrapper.CanRead);
            wrapper.Write(new byte[] { 0, 1, 2 }, 1, 2);
            wrapper.Write(new byte[] { 3, 4 }.AsSpan());
            wrapper.Flush();
        }
        output.WriteByte(5);
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5 }, output.ToArray());
    }

    [Fact]
    public void SeekableTruncatedFieldIsRejectedWithoutAdvancingStream()
    {
        using var source = new MemoryStream(new byte[] { 1, 2 });
        using var reader = new BinaryReader(source);
        Assert.Throws<EndOfStreamException>(() => BoundedInput.ReadExactly(reader, 3, 3));
        Assert.Equal(0L, source.Position);
        Assert.Equal(new byte[] { 1, 2 }, BoundedInput.ReadExactly(reader, 2, 2));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BlockWriterReservesTerminatorAndRejectsExhaustedCount(bool authenticated)
    {
        using var output = new MemoryStream();
        using var writer = new BlockWriteStream(output, authenticated ? new byte[64] : null,
            new KdbxResourceLimits { MaxBlockBytes = 2, MaxBlocks = 1 }, default);
        Assert.Throws<InvalidDataException>(() => writer.Write(new byte[] { 1, 2 }));
        Assert.Equal(0L, output.Length);
    }

    [Fact]
    public void LegacyBlockIndexMismatchIsRejectedBeforeExposingPlaintext()
    {
        using var output = new MemoryStream();
        var limits = new KdbxResourceLimits();
        using (var writer = new BlockWriteStream(output, null, limits, default))
        {
            writer.Write(new byte[] { 1, 2 });
            writer.Complete();
        }
        byte[] bytes = output.ToArray();
        bytes[0] = 1;
        using var reader = new BlockReadStream(new MemoryStream(bytes), null, limits, default);
        byte[] destination = [99, 99];
        Assert.Throws<InvalidDataException>(() => reader.Read(destination, 0, destination.Length));
        Assert.Equal(new byte[] { 99, 99 }, destination);
    }

    private sealed class CallbackKdf(Func<byte[], byte[]> transform) : IKdf
    {
        public byte[] Transform(byte[] rawKey) => transform(rawKey);
    }

    [Fact]
    public void ExternalKdfReturningInputDoesNotLoseDerivedKeyWhenInputIsWiped()
    {
        using var key = new CompositeKey("synthetic");
        byte[] expected = key.GetRawKey();
        byte[]? captured = null;
        var kdf = new CallbackKdf(raw => { captured = raw; return raw; });
        using var derived = DerivedKey.Derive(key, kdf);
        Assert.NotNull(captured);
        Assert.All(captured, b => Assert.Equal((byte)0, b));
        Assert.Equal(expected, derived.GetRawKey());
        Assert.NotSame(captured, derived.GetRawKey());
    }

    [Fact]
    public void InvalidExternalKdfResultIsWipedAndAdmissionIsReleased()
    {
        using var key = new CompositeKey("synthetic");
        byte[] result = Enumerable.Repeat((byte)0xA5, 31).ToArray();
        byte[]? captured = null;
        var kdf = new CallbackKdf(raw => { captured = raw; return result; });
        Assert.Equal(KdbxErrorCode.Credential, Assert.Throws<KdbxException>(() => DerivedKey.Derive(key, kdf)).Code);
        Assert.NotNull(captured);
        Assert.All(captured, b => Assert.Equal((byte)0, b));
        Assert.All(result, b => Assert.Equal((byte)0, b));
        using var derived = DerivedKey.Derive(key, new AesKdf(new byte[32], 1));
        Assert.Equal(32, derived.GetRawKey().Length);
    }

    [Fact]
    public void CancellationAfterExternalKdfWipesBothOwnedBuffers()
    {
        using var key = new CompositeKey("synthetic");
        using var cts = new CancellationTokenSource();
        byte[] result = Enumerable.Repeat((byte)0xA5, 32).ToArray();
        byte[]? captured = null;
        var kdf = new CallbackKdf(raw => { captured = raw; cts.Cancel(); return result; });
        Assert.ThrowsAny<OperationCanceledException>(() => DerivedKey.Derive(key, kdf, cts.Token));
        Assert.NotNull(captured);
        Assert.All(captured, b => Assert.Equal((byte)0, b));
        Assert.All(result, b => Assert.Equal((byte)0, b));
        using var derived = DerivedKey.Derive(key, new AesKdf(new byte[32], 1));
        Assert.Equal(32, derived.GetRawKey().Length);
    }

    [Fact]
    public void InvalidCryptoArgumentsAndUnsupportedInnerStreamFailClosed()
    {
        var aes = new AesKdf(new byte[32], 1);
        Assert.Throws<ArgumentException>(() => aes.Transform(new byte[31]));
        Assert.Throws<ArgumentNullException>(() => aes.Transform(null!));
        var argon = new Argon2Kdf(new byte[16], 1, 32, 1);
        Assert.Throws<ArgumentNullException>(() => argon.Transform(null!));
        Assert.Throws<NotSupportedException>(() => new ProtectedStream((ProtectedStreamAlgorithm)99, new byte[32]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2Kdf(new byte[16], 1, 32, 1, (Argon2Type)99));
    }

    [Fact]
    public void MissingDestinationDirectoryReportsIoFailureAndAllowsRetry()
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-reserve-").FullName;
        try
        {
            using var db = Create();
            var events = new List<KdbxOperationProgress>();
            db.DetailedProgress = events.Add;
            Assert.Throws<DirectoryNotFoundException>(() => db.SaveAs(Path.Combine(directory, "absent", "vault.kdbx")));
            Assert.Equal(KdbxOperationStage.Failed, events[^1].Stage);
            Assert.Null(events[^1].ErrorCode);
            Assert.Null(db.FileInfo);
            Assert.Empty(Directory.GetFileSystemEntries(directory));
            db.SaveAs(Path.Combine(directory, "vault.kdbx"));
            Assert.Equal(KdbxOperationStage.Completed, events[^1].Stage);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Theory]
    [InlineData("memory")]
    [InlineData("iterations")]
    [InlineData("parallelism")]
    [InlineData("work")]
    [InlineData("aes")]
    public void SaveEnforcesKdfPolicyBeforeCreatingTemporaryFile(string limit)
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-reserve-").FullName;
        try
        {
            using var db = Create();
            if (limit != "aes") db.Settings.Kdf = new Argon2Kdf(new byte[16], 2, 64, 2);
            switch (limit)
            {
                case "memory": db.ResourceLimits.MaxArgon2MemoryKib = 63; break;
                case "iterations": db.ResourceLimits.MaxArgon2Iterations = 1; break;
                case "parallelism": db.ResourceLimits.MaxArgon2Parallelism = 1; break;
                case "work": db.ResourceLimits.MaxArgon2Work = 127; break;
                case "aes": db.ResourceLimits.MaxAesRounds = 1; break;
                default: throw new InvalidOperationException();
            }
            Assert.Equal(KdbxErrorCode.ResourceLimit, Assert.Throws<KdbxException>(() => db.SaveAs(Path.Combine(directory, "vault.kdbx"))).Code);
            Assert.Empty(Directory.GetFileSystemEntries(directory));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task CancellationAtCommitPreservesOriginalFileAndAllowsRetry()
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-reserve-").FullName;
        try
        {
            using var db = Create();
            string path = Path.Combine(directory, "vault.kdbx");
            db.SaveAs(path);
            byte[] before = File.ReadAllBytes(path);
            db.RootGroup.AddEntry(new Entry { Title = "new" });
            using var cts = new CancellationTokenSource();
            db.DetailedProgress = progress => { if (progress.Stage == KdbxOperationStage.Commit) cts.Cancel(); };
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => db.SaveAsync(cts.Token));
            Assert.Equal(before, File.ReadAllBytes(path));
            Assert.Single(Directory.GetFileSystemEntries(directory));
            db.DetailedProgress = null;
            await db.SaveAsync();
            using var reopened = KdbxDatabase.Open(path, "synthetic-test-password");
            Assert.Equal("new", Assert.Single(reopened.RootGroup.Entries).Title);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }
}
