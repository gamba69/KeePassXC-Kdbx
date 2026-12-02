using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;

namespace KeePassXC.Kdbx;

/// <summary>
/// Identifies the serialization format of a generated key file.
/// </summary>
public enum KeyFileFormat
{
    /// <summary>
    /// KeePass XML key-file format version 1.0.
    /// </summary>
    Xml,

    /// <summary>
    /// A raw 32-byte key.
    /// </summary>
    Raw,

    /// <summary>KeePass XML key-file version 2.0 with a four-byte SHA-256 checksum.</summary>
    XmlV2,

    /// <summary>A 64-character hexadecimal representation of a raw key.</summary>
    Hex
}

/// <summary>
/// Provides methods for generating KeePass key files.
/// </summary>
public static class KeyFile
{

    /// <summary>
    /// Generates a new random key file and writes it to <paramref name="path"/>.
    /// </summary>
    /// <param name="path">The path at which to create a new key file. Existing files are never overwritten.</param>
    /// <param name="format">The key-file format.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="format"/> is not supported.</exception>
    /// <exception cref="IOException">The key file cannot be written.</exception>
    public static void Generate(string path, KeyFileFormat format = KeyFileFormat.Xml)
    {
        var key32 = RandomNumberGenerator.GetBytes(32);
        byte[]? bytes = null;
        try
        {
            bytes = format switch
            {
                KeyFileFormat.Xml => BuildXml(key32),
                KeyFileFormat.XmlV2 => BuildXml(key32, true),
                KeyFileFormat.Hex => Encoding.ASCII.GetBytes(Convert.ToHexString(key32)),
                KeyFileFormat.Raw => key32,
                _ => throw new ArgumentOutOfRangeException(nameof(format)),
            };
            string target = Path.GetFullPath(path);
            if (File.Exists(target) || Directory.Exists(target)) throw new IOException("Key-file destination already exists.");
            string temporary = Path.Combine(Path.GetDirectoryName(target)!, $".key-{Guid.NewGuid():N}.tmp");
            bool created = false;
            try
            {
                var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
                if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                using (var stream = new FileStream(temporary, options))
                {
                    created = true;
                    stream.Write(bytes);
                    stream.Flush(flushToDisk: true);
                }
                File.Move(temporary, target);
                created = false;
            }
            finally
            {
                if (created)
                {
                    try { File.Delete(temporary); }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key32);
            if (bytes is not null) CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static byte[] BuildXml(byte[] key32, bool v2 = false)
    {
        var doc = new XDocument(
            new XDeclaration("1.0", "utf-8", null),
            new XElement("KeyFile",
                new XElement("Meta",
                    new XElement("Version", v2 ? "2.0" : "1.0")),
                new XElement("Key",
                    v2 ? new XElement("Data", new XAttribute("Hash", Convert.ToHexString(SHA256.HashData(key32).AsSpan(0, 4))), Convert.ToHexString(key32))
                       : new XElement("Data", Convert.ToBase64String(key32)))));

        using var ms = new SensitiveMemoryStream();
        using (var writer = System.Xml.XmlWriter.Create(ms, new System.Xml.XmlWriterSettings { Encoding = Encoding.UTF8, Indent = true, CloseOutput = false }))
            doc.Save(writer);
        return ms.ToArray();
    }
}
