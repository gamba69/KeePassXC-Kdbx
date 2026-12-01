using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace KeePassXC.Kdbx;

/// <summary>
/// Builds the composite key used to unlock a KDBX database.
/// </summary>
/// <remarks>
/// A composite key can contain password and key-file components. Components are combined in the
/// order in which they are added.
/// </remarks>
public class CompositeKey : IDisposable
{

    private readonly List<byte[]> _components = [];
    private readonly object _gate = new();
    private bool _disposed;

    private void EnsureActive() => ObjectDisposedException.ThrowIf(_disposed, this);

    // Snapshot ownership: the database never consumes the caller's key.
    internal CompositeKey Copy()
    {
        lock (_gate)
        {
            EnsureActive();
            var copy = new CompositeKey();
            try
            {
                foreach (var component in _components) copy._components.Add(component.ToArray());
                return copy;
            }
            catch { copy.Dispose(); throw; }
        }
    }

    /// <summary>
    /// Initializes an empty composite key.
    /// </summary>
    public CompositeKey() { }

    /// <summary>
    /// Initializes a composite key with a password component.
    /// </summary>
    /// <param name="password">The database password.</param>
    public CompositeKey(string password)
    {
        AddPassword(password);
    }

    /// <summary>
    /// Initializes a composite key with password and key-file components.
    /// </summary>
    /// <param name="password">The database password.</param>
    /// <param name="keyFile">The path to a KeePass key file.</param>
    /// <exception cref="IOException">The key file cannot be read.</exception>
    public CompositeKey(string password, string keyFile)
    {
        AddPassword(password);
        try { AddKeyFile(keyFile); }
        catch { Zeroize(); throw; }
    }

    /// <summary>
    /// Adds a password component.
    /// </summary>
    /// <param name="password">The database password.</param>
    /// <returns>This instance, for fluent composition.</returns>
    public CompositeKey AddPassword(string password)
    {
        lock (_gate)
        {
            EnsureActive();
            ArgumentNullException.ThrowIfNull(password);
            byte[] bytes = Encoding.UTF8.GetBytes(password);
            try { _components.Add(SHA256.HashData(bytes)); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
            return this;
        }
    }

    /// <summary>
    /// Adds a component read from a KeePass key file.
    /// </summary>
    /// <param name="path">The path to the key file.</param>
    /// <returns>This instance, for fluent composition.</returns>
    /// <exception cref="IOException">The key file cannot be read.</exception>
    /// <exception cref="KdbxException">The key file is malformed or exceeds processing limits.</exception>
    public CompositeKey AddKeyFile(string path)
    {
        lock (_gate)
        {
            EnsureActive();
            try { _components.Add(ReadKeyFile(path)); }
            catch (InvalidDataException error)
            {
                KdbxFailure.TryClassify(error, out var code);
                throw new KdbxException(code == KdbxErrorCode.ResourceLimit ? code : KdbxErrorCode.Credential);
            }
            return this;
        }
    }

    /// <summary>Adds a pre-derived 32-byte composite-key component, copying the input.</summary>
    /// <param name="component">Exactly 32 bytes; not a raw hardware challenge response.</param>
    /// <returns>This instance, for fluent composition.</returns>
    public CompositeKey AddComponent(byte[] component)
    {
        lock (_gate)
        {
            EnsureActive();
            ArgumentNullException.ThrowIfNull(component);
            if (component.Length != 32) throw new ArgumentException("A composite-key component must be 32 bytes.", nameof(component));
            _components.Add(component.ToArray());
            return this;
        }
    }

    internal void Zeroize()
    {
        lock (_gate)
        {
            foreach (var c in _components) CryptographicOperations.ZeroMemory(c);
            _components.Clear();
        }
    }

    /// <summary>Clears owned key components and prevents further use. Database snapshots are independent.</summary>
    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    /// <summary>Releases owned key components. Derived types must call the base implementation.</summary>
    /// <param name="disposing">True for explicit disposal.</param>
    protected virtual void Dispose(bool disposing)
    {
        if (!disposing) return;
        lock (_gate)
        {
            if (_disposed) return;
            Zeroize();
            _disposed = true;
        }
    }

    internal byte[] GetRawKey()
    {
        lock (_gate)
        {
            EnsureActive();
            if (_components.Count == 0)
                throw KdbxFailure.MissingCredential();
            var buffer = new byte[checked(_components.Count * 32)];
            int offset = 0;
            foreach (var c in _components)
            {
                c.CopyTo(buffer, offset);
                offset += 32;
            }
            try { return SHA256.HashData(buffer); }
            finally { CryptographicOperations.ZeroMemory(buffer); }
        }
    }

    private static byte[] ReadKeyFile(string path)
    {
        // Key files can be arbitrary binary data; keep the input bounded before allocating.
        using var stream = File.OpenRead(path);
        using var buffer = new SensitiveMemoryStream();
        BoundedInput.Copy(stream, buffer, 16 * 1024 * 1024);
        byte[] data = buffer.ToArray();
        try
        {
            if (TryParseXmlKeyFile(data, out var xmlKey)) return xmlKey!;
            if (data.Length == 64 && TryParseHex(data, out var hexKey)) return hexKey!;
            if (data.Length == 32) return data.ToArray();
            return SHA256.HashData(data);
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    private static bool TryParseXmlKeyFile(byte[] data, out byte[]? key)
    {
        key = null;

        XDocument doc;
        try
        {
            using var stream = new MemoryStream(data);
            using var reader = new GuardedXmlReader(XmlReader.Create(stream, new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = 16 * 1024 * 1024
            }), new KdbxResourceLimits(), CancellationToken.None);
            doc = XDocument.Load(reader);
        }
        catch (XmlException)
        {
            return false;
        }

        if (doc.Root?.Name.LocalName != "KeyFile")
            return false;

        var dataElement = doc.Root.Element("Key")?.Element("Data")
            ?? throw new InvalidDataException("The KeePass XML key file does not contain key data.");
        var version = doc.Root.Element("Meta")?.Element("Version")?.Value.Trim();

        try
        {
            key = version?.StartsWith("2.", StringComparison.Ordinal) == true
                ? Convert.FromHexString(string.Concat(dataElement.Value.Where(c => !char.IsWhiteSpace(c))))
                : Convert.FromBase64String(dataElement.Value.Trim());
        }
        catch (FormatException ex)
        {
            throw new InvalidDataException("The KeePass XML key file contains invalid key data.", ex);
        }

        try
        {
            if (key.Length != 32) throw new InvalidDataException("A KeePass XML key file must contain a 32-byte key.");
            if (version?.StartsWith("2.", StringComparison.Ordinal) == true) ValidateXmlV2Hash(dataElement, key);
        }
        catch { CryptographicOperations.ZeroMemory(key); key = null; throw; }

        return true;
    }

    private static void ValidateXmlV2Hash(XElement dataElement, byte[] key)
    {
        var actualHash = dataElement.Attribute("Hash")?.Value.Trim()
            ?? throw new InvalidDataException("A KeePass XML v2 key file must contain a key hash.");
        var expectedHash = Convert.ToHexString(SHA256.HashData(key).AsSpan(0, 4));

        if (!actualHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The KeePass XML v2 key-file hash is invalid.");
    }

    private static bool TryParseHex(byte[] data, out byte[]? key)
    {
        key = null;
        try
        {
            key = Convert.FromHexString(Encoding.ASCII.GetString(data).Trim());
            if (key.Length == 32) return true;
            CryptographicOperations.ZeroMemory(key);
            key = null;
            return false;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
