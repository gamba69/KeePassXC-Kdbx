using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace KeePassXC.Kdbx;

/// <summary>Hash algorithm for RFC 6238 one-time passwords.</summary>
public enum TotpAlgorithm
{
    /// <summary>HMAC-SHA1 (the standard default).</summary>
    Sha1,
    /// <summary>HMAC-SHA256.</summary>
    Sha256,
    /// <summary>HMAC-SHA512.</summary>
    Sha512
}

/// <summary>Parsed time-based OTP configuration. Reading a configuration never modifies the entry.</summary>
/// <remarks>Secrets are managed strings, like entry passwords. Do not log or implicitly export them.</remarks>
public sealed class TotpCredential
{
    private static readonly string[] Fields = ["otp", "TOTP Seed", "TOTP Settings", "TimeOtp-Secret-Base32", "TimeOtp-Secret", "TimeOtp-Secret-Hex", "TimeOtp-Secret-Base64", "TimeOtp-Algorithm", "TimeOtp-Length", "TimeOtp-Period"];
    private readonly string _secret;

    /// <summary>Creates a validated Base32 TOTP configuration.</summary>
    /// <param name="secret">Base32 secret, with optional padding and whitespace.</param>
    /// <param name="algorithm">HMAC algorithm.</param>
    /// <param name="digits">Decimal digits (1–10), or five for Steam.</param>
    /// <param name="period">Time step in seconds, from 1 to 86400.</param>
    /// <param name="steam">Use the Steam alphabet rather than decimal digits.</param>
    public TotpCredential(string secret, TotpAlgorithm algorithm = TotpAlgorithm.Sha1, int digits = 6, int period = 30, bool steam = false)
    {
        ArgumentNullException.ThrowIfNull(secret);
        if (!Enum.IsDefined(algorithm) || digits is < 1 or > 10 || period is < 1 or > 86400 || (steam && digits != 5))
            throw Invalid();
        if (secret.Length > 65536) throw Invalid();
        _secret = string.Concat(secret.Where(c => !char.IsWhiteSpace(c))).ToUpperInvariant();
        var bytes = DecodeSecret(_secret);
        CryptographicOperations.ZeroMemory(bytes);
        Algorithm = algorithm;
        Digits = digits;
        Period = period;
        IsSteam = steam;
    }

    /// <summary>Gets the configured HMAC algorithm.</summary>
    public TotpAlgorithm Algorithm { get; }
    /// <summary>Gets the code length.</summary>
    public int Digits { get; }
    /// <summary>Gets the period in seconds.</summary>
    public int Period { get; }
    /// <summary>Gets whether Steam encoding is used.</summary>
    public bool IsSteam { get; }

    /// <summary>Reads KeePassXC legacy, otpauth, KeeOtp or KeePass 2 TOTP attributes in KeePassXC precedence order.</summary>
    /// <param name="entry">Source entry.</param>
    /// <returns>A validated configuration, or null when no supported fields exist.</returns>
    /// <exception cref="FormatException">The selected configuration is malformed or unsupported.</exception>
    public static TotpCredential? Read(Entry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        string Value(string key) => entry.Strings.GetValueOrDefault(key)?.Value ?? "";
        if (entry.Strings.ContainsKey("TOTP Settings") || entry.Strings.ContainsKey("TOTP Seed"))
        {
            var settings = Value("TOTP Settings").Split(';');
            if (settings.Length == 2 && settings[1] == "S") return new(Value("TOTP Seed"), digits: 5, steam: true);
            if (settings.Length == 1 && settings[0].Length == 0) return new(Value("TOTP Seed"));
            if (settings.Length != 2) throw Invalid();
            return new(Value("TOTP Seed"), digits: Number(settings[1], 6), period: Number(settings[0], 30));
        }
        if (entry.Strings.ContainsKey("otp")) return Parse(Value("otp"));
        string[] representations = ["TimeOtp-Secret-Base32", "TimeOtp-Secret-Hex", "TimeOtp-Secret-Base64", "TimeOtp-Secret"];
        var present = representations.Where(entry.Strings.ContainsKey).ToArray();
        if (present.Length == 0) return null;
        if (present.Length != 1) throw Invalid();
        string kind = present[0];
        string secret = Value(kind);
        if (secret.Length > 65536) throw Invalid();
        if (kind != "TimeOtp-Secret-Base32")
        {
            byte[] bytes;
            try
            {
                bytes = kind switch
                {
                    "TimeOtp-Secret-Hex" => Convert.FromHexString(secret),
                    "TimeOtp-Secret-Base64" => Convert.FromBase64String(secret),
                    _ => new UTF8Encoding(false, true).GetBytes(secret)
                };
            }
            catch (Exception ex) when (ex is FormatException or EncoderFallbackException) { throw Invalid(); }
            try { secret = EncodeSecret(bytes); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        return new(secret, Hash(Value("TimeOtp-Algorithm")), Number(Value("TimeOtp-Length"), 6), Number(Value("TimeOtp-Period"), 30));
    }

    /// <summary>Parses an otpauth TOTP URI or KeeOtp key/size/step query. HOTP and unknown algorithms are rejected.</summary>
    /// <param name="value">Secret-bearing configuration string.</param>
    /// <returns>A validated TOTP configuration.</returns>
    public static TotpCredential Parse(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > 65536) throw Invalid();
        bool uri = value.StartsWith("otpauth:", StringComparison.OrdinalIgnoreCase);
        string query = value;
        if (uri)
        {
            if (!Uri.TryCreate(value, UriKind.Absolute, out var parsed) || parsed.Host != "totp" || parsed.UserInfo.Length != 0 || parsed.Fragment.Length != 0)
                throw Invalid();
            query = parsed.Query.TrimStart('?');
        }
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in query.Split('&'))
        {
            int index = part.IndexOf('=');
            if (index <= 0 || !map.TryAdd(Uri.UnescapeDataString(part[..index]), Uri.UnescapeDataString(part[(index + 1)..]))) throw Invalid();
        }
        string Get(string name) => map.GetValueOrDefault(name) ?? "";
        var encoder = Get("encoder");
        bool steam = encoder.Equals("steam", StringComparison.OrdinalIgnoreCase);
        if (encoder.Length != 0 && !steam) throw Invalid();
        return new(Get(uri ? "secret" : "key"), Hash(Get(uri ? "algorithm" : "otpHashMode")),
            Number(Get(uri ? "digits" : "size"), steam ? 5 : 6), Number(Get(uri ? "period" : "step"), 30), steam);
    }

    /// <summary>Generates the code at the supplied instant (Unix time, T0 = 0).</summary>
    /// <param name="time">Instant to evaluate.</param>
    /// <returns>The time-based one-time password.</returns>
    public string Generate(DateTimeOffset time)
    {
        long seconds = time.ToUnixTimeSeconds();
        if (seconds < 0) throw new ArgumentOutOfRangeException(nameof(time));
        var key = DecodeSecret(_secret);
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, seconds / Period);
        byte[]? hash = null;
        try
        {
            hash = Algorithm switch
            {
                TotpAlgorithm.Sha1 => HMACSHA1.HashData(key, counter),
                TotpAlgorithm.Sha256 => HMACSHA256.HashData(key, counter),
                TotpAlgorithm.Sha512 => HMACSHA512.HashData(key, counter),
                _ => throw Invalid()
            };
            uint number = BinaryPrimitives.ReadUInt32BigEndian(hash.AsSpan(hash[^1] & 15, 4)) & 0x7fffffffu;
            if (IsSteam)
            {
                const string alphabet = "23456789BCDFGHJKMNPQRTVWXY";
                Span<char> code = stackalloc char[5];
                for (int i = 0; i < code.Length; i++) { code[i] = alphabet[(int)(number % (uint)alphabet.Length)]; number /= (uint)alphabet.Length; }
                return new string(code);
            }
            ulong modulus = 1;
            for (int i = 0; i < Digits; i++) modulus *= 10;
            return (number % modulus).ToString("D" + Digits.ToString(CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(counter);
            if (hash is not null) CryptographicOperations.ZeroMemory(hash);
        }
    }

    /// <summary>Explicitly exports the secret-bearing otpauth URI. Do not log the result.</summary>
    /// <param name="issuer">Issuer label.</param>
    /// <param name="account">Account label.</param>
    /// <returns>An otpauth TOTP URI.</returns>
    public string ToOtpAuthUri(string issuer, string account)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        ArgumentNullException.ThrowIfNull(account);
        string label = Uri.EscapeDataString(issuer) + ":" + Uri.EscapeDataString(account);
        return $"otpauth://totp/{label}?secret={Uri.EscapeDataString(_secret.TrimEnd('='))}&issuer={Uri.EscapeDataString(issuer)}&algorithm={Algorithm.ToString().ToUpperInvariant()}&digits={Digits.ToString(CultureInfo.InvariantCulture)}&period={Period.ToString(CultureInfo.InvariantCulture)}" + (IsSteam ? "&encoder=steam" : "");
    }

    /// <summary>Explicitly replaces recognized TOTP fields with a protected otpauth field, leaving other attributes untouched.</summary>
    /// <param name="entry">Destination entry.</param>
    public void WriteTo(Entry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        string uri = ToOtpAuthUri(entry.Title, entry.UserName);
        foreach (var field in Fields) entry.Strings.Remove(field);
        entry.Strings["otp"] = new EntryString { Value = uri, Protected = true };
    }

    private static int Number(string value, int fallback) => value.Length == 0 ? fallback : int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int number) ? number : throw Invalid();
    private static TotpAlgorithm Hash(string value) => value.ToUpperInvariant() switch
    {
        "" or "SHA1" or "HMAC-SHA-1" => TotpAlgorithm.Sha1,
        "SHA256" or "HMAC-SHA-256" => TotpAlgorithm.Sha256,
        "SHA512" or "HMAC-SHA-512" => TotpAlgorithm.Sha512,
        _ => throw Invalid()
    };
    private static FormatException Invalid() => new("Invalid or unsupported TOTP configuration.");

    private static string EncodeSecret(ReadOnlySpan<byte> secret)
    {
        if (secret.Length > 40960) throw Invalid();
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var result = new char[(secret.Length * 8 + 4) / 5];
        int bits = 0, accumulator = 0, offset = 0;
        try
        {
            foreach (byte value in secret)
            {
                accumulator = (accumulator << 8) | value;
                bits += 8;
                while (bits >= 5) { bits -= 5; result[offset++] = alphabet[(accumulator >> bits) & 31]; }
                accumulator &= (1 << bits) - 1;
            }
            if (bits != 0) result[offset] = alphabet[accumulator << (5 - bits)];
            return new string(result);
        }
        finally { Array.Clear(result); }
    }

    private static byte[] DecodeSecret(string secret)
    {
        int length = secret.TrimEnd('=').Length;
        int padding = secret.Length - length;
        int remainder = length % 8;
        if (length == 0 || remainder is 1 or 3 or 6 || (padding != 0 && (secret.Length % 8 != 0 || padding != (8 - remainder) % 8))) throw Invalid();
        byte[] output = new byte[length * 5 / 8];
        int bits = 0, accumulator = 0, offset = 0;
        try
        {
            for (int i = 0; i < length; i++)
            {
                char c = secret[i];
                int value = c is >= 'A' and <= 'Z' ? c - 'A' : c is >= '2' and <= '7' ? c - '2' + 26 : -1;
                if (value < 0) throw Invalid();
                accumulator = (accumulator << 5) | value;
                bits += 5;
                if (bits >= 8) { bits -= 8; output[offset++] = (byte)(accumulator >> bits); accumulator &= (1 << bits) - 1; }
            }
            if (accumulator != 0) throw Invalid();
            return output;
        }
        catch { CryptographicOperations.ZeroMemory(output); throw; }
    }
}
