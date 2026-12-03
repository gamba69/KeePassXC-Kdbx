using System.Security.Cryptography;
using System.Text;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

[Collection("Resource admission")]
public sealed class FinalCoverageTests
{
    private static KdbxDatabase Create(KdbxFormat format = KdbxFormat.Kdbx4) =>
        KdbxDatabase.Create("coverage-synthetic", new KdbxSettings
        {
            Format = format,
            Kdf = new AesKdf(new byte[32], 32),
            Cipher = CipherAlgorithm.Aes256Cbc
        });

    private static void AssertCode(KdbxErrorCode expected, Exception error)
    {
        Assert.True(KdbxFailure.TryClassify(error, out var code));
        Assert.Equal(expected, code);
    }

    private static Dictionary<string, object> ArgonParameters() => new()
    {
        ["$UUID"] = GuidRfc4122.ToBytes(Argon2Kdf.Argon2idUuid),
        ["S"] = new byte[32], ["P"] = 1u, ["M"] = 32768UL,
        ["I"] = 2UL, ["V"] = 0x13u
    };

    // Independent outer header framing: no writer-generated defaults can hide a
    // missing parameter. The optional hash permits testing the full reader's KDF gate.
    private static byte[] HeaderBytes(Dictionary<string, object> parameters, bool appendHash = false)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);
        writer.Write(0x9AA2D903u);
        writer.Write(0xB54BFB67u);
        writer.Write((ushort)1);
        writer.Write((ushort)4);
        Field(2, Convert.FromHexString("31C1F2E6BF714350BE5805216AFC5AFF"));
        Field(3, new byte[4]);
        Field(4, new byte[32]);
        Field(7, new byte[16]);
        Field(11, new VariantMap(parameters).Serialize());
        Field(0, [13, 10, 13, 10]);
        writer.Flush();
        byte[] header = stream.ToArray();
        return appendHash ? [.. header, .. SHA256.HashData(header)] : header;

        void Field(byte id, byte[] bytes)
        {
            writer.Write(id);
            writer.Write((uint)bytes.Length);
            writer.Write(bytes);
        }
    }

    private static KdbxHeader ReadHeader(Dictionary<string, object> parameters)
    {
        using var reader = new BinaryReader(new MemoryStream(HeaderBytes(parameters)));
        return KdbxHeader.Read(reader);
    }

    [Theory]
    [InlineData("unknown")]
    [InlineData("version")]
    [InlineData("secret")]
    [InlineData("associated")]
    public void UnsupportedKdfParametersAreRejectedBeforeDerivation(string kind)
    {
        var parameters = ArgonParameters();
        switch (kind)
        {
            case "unknown": parameters["$UUID"] = new byte[16]; break;
            case "version": parameters["V"] = 0x12u; break;
            case "secret": parameters["K"] = new byte[] { 1 }; break;
            case "associated": parameters["A"] = new byte[] { 1 }; break;
        }
        var header = ReadHeader(parameters);
        Assert.Throws<NotSupportedException>(() => header.CreateKdf());
    }

    [Fact]
    public void ArgonWorkLimitIsIndependentOfMemoryAndIterationLimits()
    {
        var header = ReadHeader(ArgonParameters());
        var limits = new KdbxResourceLimits { MaxArgon2MemoryKib = 32, MaxArgon2Iterations = 2, MaxArgon2Work = 63 };
        AssertCode(KdbxErrorCode.ResourceLimit, Assert.Throws<InvalidDataException>(() => header.CreateKdf(limits)));
        limits.MaxArgon2Work = 64;
        var kdf = Assert.IsType<Argon2Kdf>(header.CreateKdf(limits));
        Assert.Equal(32, kdf.MemoryKib);
        Assert.Equal(2, kdf.Iterations);
    }

    [Theory]
    [InlineData("$UUID")]
    [InlineData("S")]
    [InlineData("P")]
    [InlineData("M")]
    [InlineData("I")]
    [InlineData("V")]
    public void MissingKdfParameterCannotPublishModel(string field)
    {
        var parameters = ArgonParameters();
        parameters.Remove(field);
        using var db = Create();
        var original = db.RootGroup;
        using var wire = new MemoryStream(HeaderBytes(parameters, appendHash: true));
        AssertCode(KdbxErrorCode.Format, Assert.Throws<InvalidDataException>(() => new KdbxReader(db).ReadFrom(wire)));
        Assert.Same(original, db.RootGroup);
    }

    [Theory]
    [InlineData(7)]
    [InlineData(1025)]
    public void ArgonRejectsOutOfRangeSalt(int length)
    {
        var error = Assert.Throws<ArgumentOutOfRangeException>(() => new Argon2Kdf(new byte[length], 1, 32, 1));
        Assert.Equal("salt", error.ParamName);
    }

    [Fact]
    public void CancelledArgonAdmissionDoesNotPreventNextDerivation()
    {
        var kdf = new Argon2Kdf(new byte[32], 1, 32, 1);
        byte[] input = new byte[32];
        byte[] expected = kdf.Transform(input);
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        var error = Assert.ThrowsAny<OperationCanceledException>(() => kdf.Transform(input, cancel.Token));
        Assert.Equal(cancel.Token, error.CancellationToken);
        Assert.Equal(expected, kdf.Transform(input));
    }

    [Fact]
    public void CancellationDuringDerivationDiscardsResultAndReleasesAdmission()
    {
        // A controllable IKdf cancels synchronously inside Transform. This checks
        // the shared derived-key ownership boundary, not Bouncy Castle timing.
        using var cancel = new CancellationTokenSource();
        using var key = new CompositeKey("coverage-synthetic");
        var kdf = new CancellingKdf(cancel);
        var error = Assert.ThrowsAny<OperationCanceledException>(() => DerivedKey.Derive(key, kdf, cancel.Token));
        Assert.Equal(cancel.Token, error.CancellationToken);
        Assert.True(kdf.Called);
        Assert.All(kdf.Result, b => Assert.Equal((byte)0, b));
        using var next = DerivedKey.Derive(key, new AesKdf(new byte[32], 32));
        Assert.Equal(32, next.GetRawKey().Length);
    }

    private sealed class CancellingKdf(CancellationTokenSource cancel) : IKdf
    {
        internal byte[] Result { get; } = Enumerable.Repeat((byte)0x5A, 32).ToArray();
        internal bool Called { get; private set; }
        public byte[] Transform(byte[] rawKey)
        {
            Called = true;
            cancel.Cancel();
            return Result;
        }
    }

    [Fact]
    public void ProviderCancellationIsNotReportedAsInvalidCredential()
    {
        using var cancel = new CancellationTokenSource();
        using var key = new CompositeKey("coverage-synthetic");
        var provider = new CancellingProvider(cancel);
        key.AddChallengeResponse(provider);
        var error = Assert.ThrowsAny<OperationCanceledException>(() =>
            DerivedKey.Derive(key, new AesKdf(new byte[32], 32), cancel.Token));
        Assert.Equal(cancel.Token, error.CancellationToken);
        Assert.True(provider.Called);
        using var retry = new CompositeKey("coverage-synthetic");
        using var derived = DerivedKey.Derive(retry, new AesKdf(new byte[32], 32));
        Assert.Equal(32, derived.GetRawKey().Length);
    }

    private sealed class CancellingProvider(CancellationTokenSource cancel) : IKdbxChallengeResponseProvider
    {
        internal bool Called { get; private set; }
        public bool TryRespond(ReadOnlySpan<byte> challenge, Span<byte> response, CancellationToken cancellationToken)
        {
            Called = true;
            response.Fill(0x5A);
            cancel.Cancel();
            cancellationToken.ThrowIfCancellationRequested();
            return true;
        }
    }

    [Theory]
    [InlineData("1.0", "not-base64!")]
    [InlineData("2.0", "NOTHEX")]
    [InlineData("1.0", "AQ==")]
    public void InvalidRecognizedXmlKeyFileNeverFallsBackOrChangesPriorKey(string version, string data)
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, $"<KeyFile><Meta><Version>{version}</Version></Meta><Key><Data>{data}</Data></Key></KeyFile>");
            using var key = new CompositeKey("coverage-synthetic");
            byte[] before = key.GetRawKey();
            Assert.Equal(KdbxErrorCode.Credential, Assert.Throws<KdbxException>(() => key.AddKeyFile(path)).Code);
            Assert.Equal(before, key.GetRawKey());
            Assert.Equal(KdbxErrorCode.Credential, Assert.Throws<KdbxException>(() => new CompositeKey("coverage-synthetic", path)).Code);
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData("<Other>not a KeePass key file</Other>")]
    [InlineData("hex-with-whitespace")]
    public void NonKeyXmlAndShortTrimmedHexUseExactBinaryFallback(string kind)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(kind == "hex-with-whitespace" ? new string('A', 62) + "  " : kind);
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, bytes);
            using var key = new CompositeKey();
            key.AddKeyFile(path);
            Assert.Equal(SHA256.HashData(SHA256.HashData(bytes)), key.GetRawKey());
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void WrongLegacyPasswordCannotReplaceExistingModel()
    {
        using var source = Create(KdbxFormat.Kdbx3);
        using var wire = new MemoryStream();
        new KdbxWriter(source).WriteTo(wire);
        using var destination = KdbxDatabase.Create("incorrect-synthetic", new KdbxSettings { Kdf = new AesKdf(new byte[32], 32) });
        var original = destination.RootGroup;
        wire.Position = 0;
        AssertCode(KdbxErrorCode.Authentication, Assert.Throws<InvalidDataException>(() => new KdbxReader(destination).ReadFrom(wire)));
        Assert.Same(original, destination.RootGroup);
    }

    [Theory]
    [InlineData("cycle")]
    [InlineData("alias")]
    [InlineData("depth")]
    [InlineData("width")]
    public void WriteValidationRejectsExcessiveOrRepeatedModelGraph(string kind)
    {
        using var db = Create();
        var entry = new Entry();
        db.RootGroup.AddEntry(entry);
        var limits = new KdbxResourceLimits();
        switch (kind)
        {
            case "cycle": entry.History.Add(entry); break;
            case "alias":
                var snapshot = new Entry { Uuid = entry.Uuid };
                entry.History.Add(snapshot);
                entry.History.Add(snapshot);
                break;
            case "depth":
                entry.History.Add(new Entry { Uuid = entry.Uuid });
                limits.MaxXmlDepth = 3;
                break;
            case "width":
                db.RootGroup.AddEntry(new Entry());
                limits.MaxXmlNodes = 2;
                break;
        }
        try
        {
            AssertCode(KdbxErrorCode.ResourceLimit, Assert.Throws<InvalidDataException>(() => WriteModelValidation.Validate(db, limits, default)));
        }
        finally { entry.History.Clear(); }
    }

    [Fact]
    public void DirectWriteValidationAlsoRefusesProtectedLegacyAttachment()
    {
        using var db = Create(KdbxFormat.Kdbx3);
        var entry = new Entry();
        entry.Binaries.Add(new EntryBinary { Name = "synthetic", IsProtected = true, Data = [1] });
        db.RootGroup.AddEntry(entry);
        AssertCode(KdbxErrorCode.DataLossRisk, Assert.Throws<InvalidDataException>(() =>
            WriteModelValidation.Validate(db, db.ResourceLimits, default, new KdbxVersion(3, 1))));
    }

    [Fact]
    public void GroupOpaqueOwnerReportAndMissingCustomDataAnchor()
    {
        using var db = Create();
        var id = Guid.NewGuid();
        string xml = $"<KeePassFile><Meta/><Root><Group><UUID>{Convert.ToBase64String(id.ToByteArray())}</UUID>" +
            "<CustomData><Item><Key>synthetic</Key><Value>value</Value><Plugin>opaque</Plugin></Item></CustomData></Group></Root></KeePassFile>";
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(xml));
        new KdbxXmlReader(db, new ProtectedStream(ProtectedStreamAlgorithm.Salsa20, new byte[32]), true).ReadFrom(input);
        Assert.False(db.HasUnsupportedContent);
        var issue = Assert.Single(db.GetCompatibilityReport(), x => x.Code == "Content.OpaqueOwner");
        Assert.Equal("Group", issue.Location);
        Assert.Equal<Guid?>(id, issue.OwnerUuid);
        Assert.Equal("Info", issue.Severity);
        Assert.Equal(db.Version, issue.SourceVersion);
        Assert.Equal(db.Version, issue.TargetVersion);
        Assert.True(issue.CanPreserve);
        Assert.True(issue.CanConvert);
        Assert.False(issue.DataLossRisk);
        Assert.NotEmpty(issue.Resolution);
        db.RootGroup.CustomData.Clear();
        Assert.Contains("Content.PreservedNestedAnchorMissing", db.GetSaveCompatibilityIssues());
        using var output = new MemoryStream();
        Assert.Equal(KdbxErrorCode.DataLossRisk, Assert.Throws<KdbxException>(() => new KdbxWriter(db).WriteTo(output)).Code);
        Assert.Equal(0, output.Length);
    }

    [Theory]
    [InlineData("T", "Title")]
    [InlineData("U", "UserName")]
    [InlineData("P", "Password")]
    [InlineData("A", "URL")]
    [InlineData("N", "Notes")]
    public void StandardReferenceFieldsResolveWithoutChangingSource(string code, string field)
    {
        using var db = Create();
        var target = new Entry { Title = "target" };
        target.Strings[field] = new EntryString { Value = "synthetic-value", Protected = field == "Password" };
        db.RootGroup.AddEntry(target);
        var source = new Entry { Notes = $"{{ref:{code.ToLowerInvariant()}@i:{Convert.ToHexString(target.Uuid.ToByteArray()).ToLowerInvariant()}}}" };
        db.RootGroup.AddEntry(source);
        string raw = source.Notes;
        Assert.Equal("synthetic-value", db.ResolveField(source, "Notes"));
        Assert.Equal(raw, source.Notes);
    }

    [Theory]
    [InlineData("{REF:X}")]
    [InlineData("{REF:P-I:target}")]
    [InlineData("{REF:P@I-target}")]
    [InlineData("{REF:P@I:XYZ}")]
    [InlineData("{REF:P@I:ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ}")]
    [InlineData("{REF:P@I:00000000000000000000000000000000}")]
    [InlineData("{REF:P@X:target}")]
    [InlineData("{REF:X@T:target}")]
    public void UnsupportedAndMalformedReferencesRemainUnresolved(string raw)
    {
        using var db = Create();
        db.RootGroup.AddEntry(new Entry { Title = "target", Password = "synthetic-value" });
        var source = new Entry { Notes = raw };
        db.RootGroup.AddEntry(source);
        Assert.Equal(raw, db.ResolveField(source, "Notes"));
    }

    [Fact]
    public void AutoTypeCloneOwnsIndependentAssociations()
    {
        var source = new AutoType { Enabled = false, DataTransferObfuscation = 1, DefaultSequence = "{USERNAME}" };
        source.Associations.Add(new AutoTypeAssociation { Window = "synthetic", Sequence = "{PASSWORD}" });
        var clone = source.Clone();
        Assert.False(clone.Enabled);
        Assert.Equal(1, clone.DataTransferObfuscation);
        Assert.Equal(source.DefaultSequence, clone.DefaultSequence);
        var copy = Assert.Single(clone.Associations);
        Assert.NotSame(Assert.Single(source.Associations), copy);
        Assert.Equal("synthetic", copy.Window);
        Assert.Equal("{PASSWORD}", copy.Sequence);
        copy.Window = "changed";
        copy.Sequence = "changed";
        clone.Associations.Clear();
        Assert.Equal("synthetic", Assert.Single(source.Associations).Window);
        Assert.Equal("{PASSWORD}", Assert.Single(source.Associations).Sequence);
    }

    [Fact]
    public void WireVersionAndSignatureStreamOverloadsPreserveValuesAndLeaveStreamOpen()
    {
        var signature = KdbxHeader.ValidSignature;
        var version = new KdbxVersion(4, 1);
        Assert.True(new Signature().IsZero);
        Assert.False(signature.IsZero);
        using var wire = new MemoryStream();
        signature.Write(wire);
        version.Write(wire);
        Assert.Equal(Convert.FromHexString("03D9A29A67FB4BB501000400"), wire.ToArray());
        wire.Position = 0;
        var decodedSignature = Signature.Read(wire);
        var decodedVersion = KdbxVersion.Read(wire);
        Assert.Equal(signature, decodedSignature);
        Assert.Equal(signature.GetHashCode(), decodedSignature.GetHashCode());
        Assert.Equal(version, decodedVersion);
        Assert.Equal(version.GetHashCode(), decodedVersion.GetHashCode());
        Assert.False(signature.Equals((object)version));
        Assert.False(version.Equals((object)signature));
        Assert.False(signature.Equals((Signature?)null));
        Assert.False(version.Equals((KdbxVersion?)null));
        Assert.Equal("4.1", version.ToString());
        Assert.Equal(wire.Length, wire.Position);
        Assert.True(wire.CanWrite);
    }

    [Fact]
    public void UnknownCipherAndUnsupportedVariantWriterRejectRatherThanCoerce()
    {
        Assert.Throws<NotSupportedException>(() => SymmetricCipher.UuidFromAlgorithm((CipherAlgorithm)999));
        Assert.Throws<NotSupportedException>(() => new VariantMap(new Dictionary<string, object> { ["unsupported"] = 1.25 }).Serialize());
    }
}
