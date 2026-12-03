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

// MemoryStream owns the internal buffer. Wipe replaced allocations, truncated
// content, and the entire current capacity on disposal.
internal sealed class SensitiveMemoryStream : MemoryStream
{
    public override int Capacity
    {
        get => base.Capacity;
        set
        {
            // MemoryStream growth through Write/WriteByte/SetLength uses this setter.
            // Preserve the old allocation if the resize fails; never wipe live data.
            byte[] previous = GetBuffer();
            base.Capacity = value;
            if (!ReferenceEquals(previous, GetBuffer()))
                CryptographicOperations.ZeroMemory(previous);
        }
    }

    public override void SetLength(long value)
    {
        long previousLength = Length;
        base.SetLength(value);
        if (value < previousLength)
            CryptographicOperations.ZeroMemory(GetBuffer().AsSpan((int)value, (int)(previousLength - value)));
    }

    // Avoid Stream's subclass fallback, which rents a temporary array for span
    // I/O and returns it without clearing it. This stream always has origin zero.
    public override void Write(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        Write(buffer.AsSpan(offset, count));
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        long position = Position;
        long end = position + buffer.Length;
        if (end > int.MaxValue) throw new IOException("Sensitive stream is too long.");
        if (end > Length)
        {
            // A caller can hold a span over our buffer. Growth/truncation may
            // wipe that allocation before the source bytes are copied.
            if (buffer.Overlaps(GetBuffer().AsSpan()))
            {
                byte[] copy = buffer.ToArray();
                try { Write(copy.AsSpan()); }
                finally { CryptographicOperations.ZeroMemory(copy); }
                return;
            }
            SetLength(end);
        }
        buffer.CopyTo(GetBuffer().AsSpan((int)position));
        Position = end;
    }

    public override int Read(Span<byte> buffer)
    {
        long position = Position;
        int count = (int)Math.Min(buffer.Length, Math.Max(0, Length - position));
        if (count == 0) return 0;
        GetBuffer().AsSpan((int)position, count).CopyTo(buffer);
        Position = position + count;
        return count;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && TryGetBuffer(out var segment) && segment.Array is { } buffer)
            CryptographicOperations.ZeroMemory(buffer);
        base.Dispose(disposing);
    }
}
