using System.Security.Cryptography;

namespace KeePassXC.Kdbx;

internal static class BoundedInput
{
    internal static byte[] ReadExactly(BinaryReader reader, int size, int max)
    {
        if (size < 0 || size > max) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX field exceeds its size limit.");
        if (reader.BaseStream.CanSeek && size > reader.BaseStream.Length - reader.BaseStream.Position)
            throw new EndOfStreamException("Truncated KDBX field.");
        var bytes = reader.ReadBytes(size);
        if (bytes.Length != size)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new EndOfStreamException("Truncated KDBX field.");
        }
        return bytes;
    }

    internal static void Copy(Stream source, Stream destination, int max, CancellationToken ct = default)
    {
        byte[] buffer = new byte[81920];
        long total = 0;
        try
        {
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                int count = source.Read(buffer, 0, buffer.Length);
                if (count == 0) break;
                total += count;
                if (total > max) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX payload exceeds its size limit.");
                destination.Write(buffer, 0, count);
            }
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }
}

// MemoryStream owns the internal buffer. Wipe its entire allocated capacity on disposal.
internal sealed class SensitiveMemoryStream : MemoryStream
{
    protected override void Dispose(bool disposing)
    {
        if (disposing && TryGetBuffer(out var segment) && segment.Array is { } buffer)
            CryptographicOperations.ZeroMemory(buffer);
        base.Dispose(disposing);
    }
}
