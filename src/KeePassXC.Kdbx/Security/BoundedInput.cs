using System.Security.Cryptography;
using System.Buffers;

namespace KeePassXC.Kdbx;

internal static class BoundedInput
{
    internal static byte[] ReadExactly(BinaryReader reader, int size, int max)
    {
        if (size < 0 || size > max) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX field exceeds its size limit.");
        if (reader.BaseStream.CanSeek && size > reader.BaseStream.Length - reader.BaseStream.Position)
            throw new EndOfStreamException("Truncated KDBX field.");
        byte[] bytes = new byte[size];
        try { reader.BaseStream.ReadExactly(bytes); return bytes; }
        catch { CryptographicOperations.ZeroMemory(bytes); throw; }
    }

    // The final byte[] is required by the public model. Accumulate unknown-length
    // input in bounded pooled chunks rather than growing an attachment-sized array.
    internal static byte[] ReadToEnd(Stream source, int max, CancellationToken ct = default)
    {
        if (max < 0) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX payload exceeds its size limit.");
        var chunks = new List<(byte[] Buffer, int Count)>();
        int total = 0;
        try
        {
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                int capacity = Math.Min(64 * 1024, max - total);
                if (capacity == 0)
                {
                    if (source.ReadByte() != -1) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX payload exceeds its size limit.");
                    break;
                }
                byte[] chunk = ArrayPool<byte>.Shared.Rent(capacity);
                // Register ownership before any read, including failed reads.
                chunks.Add((chunk, 0));
                int used = 0;
                while (used < capacity)
                {
                    ct.ThrowIfCancellationRequested();
                    int count = source.Read(chunk, used, capacity - used);
                    if (count == 0) break;
                    used += count;
                }
                chunks[^1] = (chunk, used);
                total += used;
                if (used < capacity) break;
            }
            byte[] result = new byte[total];
            try
            {
                int offset = 0;
                foreach (var (chunk, count) in chunks)
                {
                    ct.ThrowIfCancellationRequested();
                    chunk.AsSpan(0, count).CopyTo(result.AsSpan(offset));
                    offset += count;
                }
                return result;
            }
            catch { CryptographicOperations.ZeroMemory(result); throw; }
        }
        finally
        {
            foreach (var (chunk, _) in chunks)
            {
                CryptographicOperations.ZeroMemory(chunk);
                ArrayPool<byte>.Shared.Return(chunk);
            }
        }
    }

    internal static void Copy(Stream source, Stream destination, int max, CancellationToken ct = default)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
        long total = 0;
        try
        {
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                int count = source.Read(buffer, 0, 64 * 1024);
                if (count == 0) break;
                total += count;
                if (total > max) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX payload exceeds its size limit.");
                destination.Write(buffer, 0, count);
            }
        }
        finally { CryptographicOperations.ZeroMemory(buffer); ArrayPool<byte>.Shared.Return(buffer); }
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
