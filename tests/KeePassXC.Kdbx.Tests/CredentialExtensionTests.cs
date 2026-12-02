using System.Security.Cryptography;
using System.Text;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

public sealed class CredentialExtensionTests
{
    private const string RfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    [Theory]
    [InlineData(TotpAlgorithm.Sha1, RfcSecret, "94287082", "07081804")]
    [InlineData(TotpAlgorithm.Sha256, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====", "46119246", "68084774")]
    [InlineData(TotpAlgorithm.Sha512, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=", "90693936", "25091201")]
    public void Rfc6238KnownAnswers(TotpAlgorithm algorithm, string secret, string first, string second)
    {
        var totp = new TotpCredential(secret, algorithm, 8);
        Assert.Equal(first, totp.Generate(DateTimeOffset.FromUnixTimeSeconds(59)));
        Assert.Equal(second, totp.Generate(DateTimeOffset.FromUnixTimeSeconds(1111111109)));
        Assert.Equal(first, TotpCredential.Parse(totp.ToOtpAuthUri("Issuer / x", "user@example.test")).Generate(DateTimeOffset.FromUnixTimeSeconds(59)));
    }

    [Theory]
    [InlineData("otpauth://totp/test?secret=" + RfcSecret + "&algorithm=SHA1&digits=8&period=30")]
    [InlineData("key=" + RfcSecret + "&size=8&step=30&otpHashMode=SHA1")]
    public void RecognizedOtpRepresentations(string encoded)
    {
        var entry = new Entry();
        entry.Strings["otp"] = new EntryString { Value = encoded, Protected = true };
        var totp = Assert.IsType<TotpCredential>(TotpCredential.Read(entry));
        Assert.Equal(8, totp.Digits);
        Assert.Equal(30, totp.Period);
        Assert.Equal(TotpAlgorithm.Sha1, totp.Algorithm);
        Assert.False(totp.IsSteam);
        Assert.Equal("94287082", totp.Generate(DateTimeOffset.FromUnixTimeSeconds(59)));
        Assert.Equal(encoded, entry.Strings["otp"].Value);
    }

    [Fact]
    public void LegacyAndKeePass2OtpAndExplicitReplacement()
    {
        var entry = new Entry { Title = "A", UserName = "B" };
        Assert.Null(TotpCredential.Read(entry));
        entry.Strings["TimeOtp-Secret-Base32"] = new EntryString { Value = RfcSecret, Protected = true };
        entry.Strings["TimeOtp-Algorithm"] = new EntryString { Value = "HMAC-SHA-1" };
        entry.Strings["TimeOtp-Length"] = new EntryString { Value = "8" };
        Assert.Equal("94287082", TotpCredential.Read(entry)!.Generate(DateTimeOffset.FromUnixTimeSeconds(59)));
        entry.Strings["otp"] = new EntryString { Value = "invalid" };
        entry.Strings["TOTP Seed"] = new EntryString { Value = RfcSecret };
        entry.Strings["TOTP Settings"] = new EntryString { Value = "30;8" };
        Assert.Equal("94287082", TotpCredential.Read(entry)!.Generate(DateTimeOffset.FromUnixTimeSeconds(59)));
        entry.Strings["TOTP Settings"].Value = "30;S";
        var steam = TotpCredential.Read(entry)!;
        Assert.True(steam.IsSteam);
        Assert.Equal("PV9M4", steam.Generate(DateTimeOffset.FromUnixTimeSeconds(59)));
        steam.WriteTo(entry);
        Assert.True(entry.Strings["otp"].Protected);
        Assert.False(entry.Strings.ContainsKey("TOTP Seed"));
        Assert.False(entry.Strings.ContainsKey("TimeOtp-Secret-Base32"));
        Assert.Equal("A", entry.Title);
        Assert.True(TotpCredential.Read(entry)!.IsSteam);
        Assert.Equal("PV9M4", TotpCredential.Read(entry)!.Generate(DateTimeOffset.FromUnixTimeSeconds(59)));
        entry.Strings["TOTP Seed"] = new EntryString { Value = RfcSecret };
        Assert.Equal(6, TotpCredential.Read(entry)!.Digits);
        entry.Strings["TOTP Settings"] = new EntryString { Value = "unexpected;format;extra" };
        Assert.Throws<FormatException>(() => TotpCredential.Read(entry));
    }

    [Theory]
    [InlineData("TimeOtp-Secret", "12345678901234567890")]
    [InlineData("TimeOtp-Secret-Hex", "3132333435363738393031323334353637383930")]
    [InlineData("TimeOtp-Secret-Base64", "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=")]
    public void KeePass2AlternateSecrets(string name, string value)
    {
        var entry = new Entry();
        entry.Strings[name] = new EntryString { Value = value };
        Assert.Equal("287082", TotpCredential.Read(entry)!.Generate(DateTimeOffset.FromUnixTimeSeconds(59)));
        entry.Strings["TimeOtp-Secret-Base32"] = new EntryString { Value = RfcSecret };
        Assert.Throws<FormatException>(() => TotpCredential.Read(entry));
    }

    [Theory]
    [InlineData("otpauth://hotp/test?secret=" + RfcSecret)]
    [InlineData("otpauth://totp/test?secret=" + RfcSecret + "&algorithm=MD5")]
    [InlineData("otpauth://totp/test?secret=" + RfcSecret + "&secret=" + RfcSecret)]
    [InlineData("otpauth://totp/test?secret=" + RfcSecret + "&period=0")]
    [InlineData("otpauth://totp/test?secret=" + RfcSecret + "&digits=11")]
    [InlineData("otpauth://totp/test?secret=AAA")]
    [InlineData("otpauth://totp/test?secret=AB")]
    [InlineData("otpauth://totp/test?secret=A!")]
    [InlineData("otpauth://totp/test?secret=AA===")]
    [InlineData("otpauth://totp/test?secret=" + RfcSecret + "&encoder=unknown")]
    [InlineData("invalid")]
    public void InvalidOtpIsRejectedWithoutEchoingSecret(string value)
    {
        Assert.Equal("Invalid or unsupported TOTP configuration.", Assert.Throws<FormatException>(() => TotpCredential.Parse(value)).Message);
    }

    [Fact]
    public void TotpBoundsAndWhitespace()
    {
        Assert.Throws<FormatException>(() => new TotpCredential(RfcSecret, (TotpAlgorithm)99));
        Assert.Throws<FormatException>(() => new TotpCredential(RfcSecret, steam: true));
        Assert.Throws<FormatException>(() => new TotpCredential(new string('A', 65537)));
        Assert.Throws<FormatException>(() => TotpCredential.Parse(new string('A', 65537)));
        var credential = new TotpCredential(" my====== \n");
        Assert.Equal(6, credential.Digits);
        Assert.Throws<ArgumentOutOfRangeException>(() => credential.Generate(DateTimeOffset.FromUnixTimeSeconds(-1)));
    }

    [Theory]
    [InlineData(true, "F96821630F06DD93DEB0E383F0752BBC37D127129694F821A0035EDAEA185AE9", "1458E68EE1B301CEF6AD62CF6F6BE436E5A0F72A2441E2BDFA58B611DA8191F1")]
    [InlineData(false, "8775CC4EC5D8D844783EE8353B6FC7BC9B3B738784FCC36184B17126BF241E19", "7EAF8F1821A79981108BA0F64DAC116430C60877DDE1166F3F3F5704EF3F9494")]
    public void ChallengeCompositionKnownAnswers(bool legacy, string transformed, string outer)
    {
        var master = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var salt = Enumerable.Range(32, 32).Select(i => (byte)i).ToArray();
        var provider = new MockProvider();
        using var composite = new CompositeKey("qa-password").AddChallengeResponse(provider);
        using var derived = DerivedKey.Derive(composite, new AesKdf(salt, 0), legacyMasterSeed: legacy ? master : null);
        using var encryption = new EncryptionKey(master, derived);
        Assert.Equal(transformed, Convert.ToHexString(derived.GetRawKey()));
        Assert.Equal(outer, Convert.ToHexString(encryption.GetKey()));
        Assert.Equal(legacy ? master : salt, Assert.Single(provider.Challenges));
    }

    [Theory]
    [InlineData(3, 1, false)]
    [InlineData(4, 0, false)]
    [InlineData(4, 1, true)]
    public void HardwareOnlyRoundTripAndFreshChallenges(int major, int minor, bool argon)
    {
        var provider = new MockProvider();
        using var composite = new CompositeKey().AddChallengeResponse(provider);
        var settings = new KdbxSettings
        {
            Format = major == 3 ? KdbxFormat.Kdbx3 : KdbxFormat.Kdbx4,
            SaveVersionMode = KdbxSaveVersionMode.Explicit,
            TargetVersion = new KdbxVersion((ushort)major, (ushort)minor),
            Kdf = argon ? new Argon2Kdf(new byte[32], 1, 32, 2) : new AesKdf(new byte[32], 32)
        };
        using var source = KdbxDatabase.CreateWithKey(composite, settings);
        source.RootGroup.AddEntry(new Entry { Title = "hardware-only" });
        composite.Dispose(); // The database owns its static snapshot; the provider is borrowed.
        using var stream = new MemoryStream();
        new KdbxWriter(source).WriteTo(stream);
        using var readKey = new CompositeKey().AddChallengeResponse(provider);
        using var loaded = new KdbxDatabase(readKey);
        stream.Position = 0;
        new KdbxReader(loaded).ReadFrom(stream);
        Assert.Equal("hardware-only", Assert.Single(loaded.RootGroup.Entries).Title);
        Assert.Equal(provider.Challenges[0], provider.Challenges[1]);
        using var second = new MemoryStream();
        new KdbxWriter(loaded).WriteTo(second);
        Assert.NotEqual(provider.Challenges[0], provider.Challenges[2]);
    }

    [Fact]
    public void ProviderFailuresAreSanitizedAndCancellationPropagates()
    {
        var provider = new MockProvider { Fail = true };
        using var key = new CompositeKey().AddChallengeResponse(provider);
        Assert.Throws<ArgumentException>(() => key.AddChallengeResponse(provider));
        var kdf = new AesKdf(new byte[32], 1);
        Assert.Equal(KdbxErrorCode.Credential, Assert.Throws<KdbxException>(() => DerivedKey.Derive(key, kdf)).Code);
        provider.Fail = false;
        provider.Throw = true;
        var error = Assert.Throws<KdbxException>(() => DerivedKey.Derive(key, kdf));
        Assert.Null(error.InnerException);
        Assert.Equal(KdbxErrorCode.Credential, error.Code);
        provider.Throw = false;
        using var cts = new CancellationTokenSource();
        provider.Cancel = cts;
        Assert.ThrowsAny<OperationCanceledException>(() => DerivedKey.Derive(key, kdf, cts.Token));
        key.Dispose();
        Assert.Throws<ObjectDisposedException>(() => key.AddChallengeResponse(provider));
    }

    [Theory]
    [InlineData(KeyFileFormat.XmlV2)]
    [InlineData(KeyFileFormat.Hex)]
    public void GeneratedKeyFormatsHaveCorrectRawKey(KeyFileFormat format)
    {
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        try
        {
            KeyFile.Generate(path, format);
            string text = File.ReadAllText(path);
            byte[] raw;
            if (format == KeyFileFormat.XmlV2)
            {
                var xml = System.Xml.Linq.XDocument.Parse(text);
                var data = xml.Root!.Element("Key")!.Element("Data")!;
                raw = Convert.FromHexString(data.Value);
                Assert.Equal("2.0", xml.Root!.Element("Meta")!.Element("Version")!.Value);
                Assert.Equal(Convert.ToHexString(SHA256.HashData(raw).AsSpan(0, 4)), data.Attribute("Hash")!.Value);
            }
            else raw = Convert.FromHexString(text);
            Assert.Equal(32, raw.Length);
            using var composite = new CompositeKey().AddKeyFile(path);
            Assert.Equal(SHA256.HashData(raw), composite.GetRawKey());
            Assert.Throws<IOException>(() => KeyFile.Generate(path, format));
            File.WriteAllText(path, "<KeyFile><Meta><Version>9.0</Version></Meta><Key><Data>" + Convert.ToBase64String(raw) + "</Data></Key></KeyFile>");
            Assert.Equal(KdbxErrorCode.Credential, Assert.Throws<KdbxException>(() => composite.AddKeyFile(path)).Code);
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    [InlineData(4, 1)]
    public void PasskeyAndExtensionCarriersSurviveEncryptedRoundTrip(int major, int minor)
    {
        using var source = KdbxDatabase.Create("test", new KdbxSettings
        {
            Format = major == 3 ? KdbxFormat.Kdbx3 : KdbxFormat.Kdbx4,
            SaveVersionMode = KdbxSaveVersionMode.Explicit,
            TargetVersion = new KdbxVersion((ushort)major, (ushort)minor),
            Kdf = new AesKdf(new byte[32], 32)
        });
        var entry = new Entry { Title = "test" };
        Assert.Null(PasskeyCredential.Read(entry));
        var fields = new Dictionary<string, EntryString>
        {
            ["KPEX_PASSKEY_RELYING_PARTY"] = new() { Value = "example.test" },
            ["KPXC_PASSKEY_USERNAME"] = new() { Value = "legacy" },
            ["KPEX_PASSKEY_CREDENTIAL_ID"] = new() { Value = "AQID" },
            ["KPEX_PASSKEY_PRIVATE_KEY_PEM"] = new() { Value = "synthetic PEM storage sentinel" },
            ["KPEX_PASSKEY_USER_HANDLE"] = new() { Value = "BAUG" },
            ["KPEX_PASSKEY_FLAG_BE"] = new() { Value = "1" },
            ["KPEX_PASSKEY_FLAG_BS"] = new() { Value = "0" },
            ["KPEX_PASSKEY_GENERATED_USER_ID"] = new() { Value = "generated" },
            ["KPEX_PASSKEY_FUTURE"] = new() { Value = "unknown", Protected = true }
        };
        var passkey = new PasskeyCredential(fields);
        Assert.Throws<ArgumentException>(() => new PasskeyCredential(new Dictionary<string, EntryString> { ["Password"] = new() }));
        Assert.False(new PasskeyCredential(new Dictionary<string, EntryString>()).HasRequiredMaterial);
        fields["KPEX_PASSKEY_FUTURE"].Value = "changed";
        passkey.WriteTo(entry);
        new TotpCredential(RfcSecret).WriteTo(entry);
        entry.Binaries.Add(new EntryBinary { Name = "KeeAgent.settings", Data = Encoding.UTF8.GetBytes("<settings/>") });
        entry.Strings["KP2A_URL_1"] = new EntryString { Value = "https://example.test" };
        source.Metadata.CustomData.Add(new CustomDataItem { Key = "KPXC_BROWSER_TEST", Value = "synthetic browser association" });
        if (major == 4)
        {
            source.RootGroup.CustomData.Add(new CustomDataItem { Key = "KeeShare/Reference", Value = "opaque" });
            entry.CustomData.Add(new CustomDataItem { Key = "KeePassXC-Browser Settings", Value = "opaque" });
        }
        source.RootGroup.AddEntry(entry);
        using var stream = new MemoryStream();
        new KdbxWriter(source).WriteTo(stream);
        stream.Position = 0;
        using var key = new CompositeKey("test");
        using var loaded = new KdbxDatabase(key);
        new KdbxReader(loaded).ReadFrom(stream);
        var actual = Assert.Single(loaded.RootGroup.Entries);
        var restored = PasskeyCredential.Read(actual)!;
        Assert.True(restored.HasRequiredMaterial);
        Assert.Equal("example.test", restored.RelyingParty);
        Assert.Equal("legacy", restored.UserName);
        Assert.Equal("AQID", restored.CredentialId);
        Assert.Equal("BAUG", restored.UserHandle);
        Assert.Equal("synthetic PEM storage sentinel", restored.PrivateKeyPem);
        Assert.Equal("1", restored.BackupEligible);
        Assert.Equal("0", restored.BackupState);
        Assert.Equal("unknown", restored.CopyFields()["KPEX_PASSKEY_FUTURE"].Value);
        Assert.True(restored.CopyFields()["KPEX_PASSKEY_PRIVATE_KEY_PEM"].Protected);
        Assert.Equal("287082", TotpCredential.Read(actual)!.Generate(DateTimeOffset.FromUnixTimeSeconds(59)));
        Assert.Equal(KeePassXcExtensionKind.Browser | KeePassXcExtensionKind.SshAgent, KeePassXcExtensions.Detect(actual));
        Assert.Equal(KeePassXcExtensionKind.Browser, KeePassXcExtensions.Detect(loaded.Metadata));
        Assert.Equal(major == 4 ? KeePassXcExtensionKind.KeeShare : KeePassXcExtensionKind.None, KeePassXcExtensions.Detect(loaded.RootGroup));
        Assert.Equal("<settings/>", Encoding.UTF8.GetString(Assert.Single(actual.Binaries).Data));
    }

    private sealed class MockProvider : IKdbxChallengeResponseProvider
    {
        internal List<byte[]> Challenges { get; } = [];
        internal bool Fail { get; set; }
        internal bool Throw { get; set; }
        internal CancellationTokenSource? Cancel { get; set; }
        public bool TryRespond(ReadOnlySpan<byte> challenge, Span<byte> response, CancellationToken cancellationToken)
        {
            if (Throw) throw new InvalidOperationException("private provider details");
            if (Fail) return false;
            Challenges.Add(challenge.ToArray());
            HMACSHA1.HashData("12345678901234567890"u8, challenge, response);
            Cancel?.Cancel();
            return true;
        }
    }
}
