using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed class SecurityAuditTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BlockReadFailureCannotBeRetriedPastInvalidTerminator(bool authenticated)
    {
        byte[]? key = authenticated ? new byte[64] : null;
        var limits = new KdbxResourceLimits();
        using var wire = new MemoryStream();
        using (var writer = new BlockWriteStream(wire, key, limits, default))
        {
            writer.Write(new byte[] { 1, 2, 3 });
            writer.Complete();
        }
        wire.WriteByte(99); // Valid terminator followed by prohibited trailing data.
        wire.Position = 0;
        using var reader = new BlockReadStream(wire, key, limits, default);
        byte[] output = new byte[3];
        reader.ReadExactly(output);
        Assert.Equal(new byte[] { 1, 2, 3 }, output);
        Assert.Throws<InvalidDataException>(() => reader.RequireEnd());
        long position = wire.Position;
        Assert.False(reader.CanRead);
        Assert.Throws<InvalidDataException>(() => reader.RequireEnd());
        Assert.Throws<InvalidDataException>(() => reader.ReadByte());
        Assert.Equal(position, wire.Position);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CorruptBlockCannotExposeLaterBytes(bool authenticated)
    {
        byte[]? key = authenticated ? new byte[64] : null;
        var limits = new KdbxResourceLimits { MaxBlockBytes = 2 };
        using var wire = new MemoryStream();
        using (var writer = new BlockWriteStream(wire, key, limits, default))
        {
            writer.Write(new byte[] { 1, 2, 3, 4 });
            writer.Complete();
        }
        byte[] encoded = wire.ToArray();
        encoded[authenticated ? 0 : 4] ^= 1;
        using var source = new MemoryStream(encoded);
        using var reader = new BlockReadStream(source, key, limits, default);
        byte[] destination = [99, 99];
        var error = Assert.Throws<InvalidDataException>(() => reader.Read(destination, 0, 2));
        Assert.True(KdbxFailure.TryClassify(error, out var code));
        Assert.Equal(KdbxErrorCode.Integrity, code);
        long position = source.Position;
        Assert.Throws<InvalidDataException>(() => reader.Read(destination, 0, 2));
        Assert.Equal(new byte[] { 99, 99 }, destination);
        Assert.Equal(position, source.Position);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FailedEndCheckCannotBeRetriedAfterConsumingPayload(bool authenticated)
    {
        byte[]? key = authenticated ? new byte[64] : null;
        var limits = new KdbxResourceLimits();
        using var wire = new MemoryStream();
        using (var writer = new BlockWriteStream(wire, key, limits, default))
        {
            writer.WriteByte(1);
            writer.Complete();
        }
        wire.Position = 0;
        using var reader = new BlockReadStream(wire, key, limits, default);
        Assert.Throws<InvalidDataException>(() => reader.RequireEnd());
        Assert.Throws<InvalidDataException>(() => reader.RequireEnd());
        Assert.False(reader.CanRead);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FailedBlockWriteCannotProduceSuccessfulTerminator(bool authenticated)
    {
        byte[]? key = authenticated ? new byte[64] : null;
        var limits = new KdbxResourceLimits { MaxBlockBytes = 2, MaxBlocks = 2 };
        using var wire = new MemoryStream();
        using var writer = new BlockWriteStream(wire, key, limits, default);
        writer.Write(new byte[] { 1, 2 });
        var error = Assert.Throws<InvalidDataException>(() => writer.Write(new byte[] { 3, 4 }));
        Assert.True(KdbxFailure.TryClassify(error, out var code));
        Assert.Equal(KdbxErrorCode.ResourceLimit, code);
        long length = wire.Length;
        Assert.False(writer.CanWrite);
        Assert.Same(error, Assert.Throws<InvalidDataException>(() => writer.Complete()));
        Assert.Same(error, Assert.Throws<InvalidDataException>(() => writer.WriteByte(5)));
        Assert.Same(error, Assert.Throws<InvalidDataException>(() => writer.Flush()));
        Assert.Equal(length, wire.Length);
    }

    private sealed class FailingTarget : MemoryStream
    {
        internal bool FailWrite { get; set; }
        internal bool FailFlush { get; set; }
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (FailWrite) throw new IOException("Synthetic write failure.");
            base.Write(buffer);
        }
        public override void Write(byte[] buffer, int offset, int count)
        {
            if (FailWrite) throw new IOException("Synthetic write failure.");
            base.Write(buffer, offset, count);
        }
        public override void Flush()
        {
            if (FailFlush) throw new IOException("Synthetic flush failure.");
            base.Flush();
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FailedTargetCannotBeReusedEvenIfIoRecovers(bool flush)
    {
        using var target = new FailingTarget();
        using var writer = new BlockWriteStream(target, new byte[64], new KdbxResourceLimits { MaxBlockBytes = 2 }, default);
        target.FailWrite = !flush;
        target.FailFlush = flush;
        var error = Assert.Throws<IOException>(() =>
        {
            if (flush) writer.Flush();
            else writer.Write(new byte[] { 1, 2 });
        });
        target.FailWrite = target.FailFlush = false;
        long length = target.Length;
        Assert.Same(error, Assert.Throws<IOException>(() => writer.Complete()));
        Assert.False(writer.CanWrite);
        Assert.Equal(length, target.Length);
    }

    [Fact]
    public void CompletionFailureCannotBeRetried()
    {
        using var target = new FailingTarget();
        using var writer = new BlockWriteStream(target, null, new KdbxResourceLimits(), default);
        writer.WriteByte(1);
        target.FailWrite = true;
        var error = Assert.Throws<IOException>(() => writer.Complete());
        target.FailWrite = false;
        Assert.Same(error, Assert.Throws<IOException>(() => writer.Complete()));
        Assert.Equal(0L, target.Length);
    }

    [Fact]
    public void DecodedBudgetOverrunClearsReadBytesAndCannotBeResumed()
    {
        using var source = new MemoryStream(new byte[] { 1, 2, 3, 4, 5 });
        using var reader = new BudgetReadStream(source, 2, default);
        byte[] destination = [9, 9, 9, 9];
        var error = Assert.Throws<InvalidDataException>(() => reader.Read(destination, 0, 4));
        Assert.True(KdbxFailure.TryClassify(error, out var code));
        Assert.Equal(KdbxErrorCode.ResourceLimit, code);
        Assert.Equal(new byte[] { 0, 0, 0, 9 }, destination);
        Assert.False(reader.CanRead);
        long position = source.Position;
        var retry = Assert.Throws<InvalidDataException>(() => reader.ReadByte());
        Assert.True(KdbxFailure.TryClassify(retry, out code));
        Assert.Equal(KdbxErrorCode.ResourceLimit, code);
        Assert.Equal(position, source.Position);
    }

    private sealed class CountingProvider : IKdbxChallengeResponseProvider
    {
        internal int Calls;
        public bool TryRespond(ReadOnlySpan<byte> challenge, Span<byte> response, CancellationToken cancellationToken)
        {
            Calls++;
            response.Clear();
            return true;
        }
    }

    [Fact]
    public void UnsupportedLegacyStreamIsRejectedBeforeHardwareAndKdf()
    {
        string directory = Directory.CreateTempSubdirectory("kdbx-security-audit-").FullName;
        try
        {
            string path = Path.Combine(directory, "invalid.kdbx");
            var header = KdbxHeader.CreateNewV3(CipherAlgorithm.Aes256Cbc,
                (ProtectedStreamAlgorithm)99, 100_000_000, false);
            using (var output = File.Create(path)) header.Write(output);
            var provider = new CountingProvider();
            using var key = new CompositeKey("synthetic");
            key.AddChallengeResponse(provider);
            using var db = new KdbxDatabase(path, key);
            var error = Assert.Throws<KdbxException>(() => db.Open());
            Assert.Equal(KdbxErrorCode.Unsupported, error.Code);
            Assert.Null(error.InnerException);
            Assert.Equal(0, provider.Calls);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public void LegacyHeaderClearsReplacedAndCurrentKeyMaterial()
    {
        var header = KdbxHeader.CreateNewV3(CipherAlgorithm.Aes256Cbc, ProtectedStreamAlgorithm.Salsa20, 2, false);
        byte[] old = header.ProtectedStreamKey!;
        byte[] replacement = Enumerable.Repeat((byte)42, 32).ToArray();
        byte[] start = header.StreamStartBytes!;
        header.SetInnerStream(ProtectedStreamAlgorithm.Salsa20, replacement);
        Assert.All(old, b => Assert.Equal((byte)0, b));
        header.SetInnerStream(ProtectedStreamAlgorithm.Salsa20, replacement);
        Assert.All(replacement, b => Assert.Equal((byte)42, b));
        header.ClearLegacyMaterial();
        Assert.All(replacement, b => Assert.Equal((byte)0, b));
        Assert.All(start, b => Assert.Equal((byte)0, b));
    }
}
