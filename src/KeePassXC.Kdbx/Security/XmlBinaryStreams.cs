using System.Buffers;
using System.Security.Cryptography;
using System.Xml;

namespace KeePassXC.Kdbx;

// Consume text through the guarded reader, not ReadElementContentAsBase64 on
// its underlying reader (which would bypass node/depth checks). No large XML string.
internal sealed class XmlBinaryReadStream : ForwardStream
{
    private const int Chunk = 8192; // divisible by four
    private const int DecodedChunk = Chunk / 4 * 3;
    private static readonly SearchValues<char> Whitespace = SearchValues.Create(" \t\r\n");
    private readonly XmlReader _reader;
    private readonly CancellationToken _ct;
    private readonly long _limit;
    private readonly int _depth;
    private readonly char[] _input = ArrayPool<char>.Shared.Rent(Chunk);
    private readonly char[] _symbols = ArrayPool<char>.Shared.Rent(Chunk);
    private readonly byte[] _decoded = ArrayPool<byte>.Shared.Rent(DecodedChunk);
    private int _inputOffset, _inputCount, _offset, _count;
    private long _total;
    private bool _ended, _padded, _disposed;

    internal XmlBinaryReadStream(XmlReader reader, long limit, CancellationToken ct)
    {
        _reader = reader;
        _ct = ct;
        _limit = limit;
        _depth = reader.Depth;
        try
        {
            _ended = reader.IsEmptyElement;
            reader.Read();
        }
        catch { Dispose(); throw; }
    }

    public override bool CanRead => !_disposed;
    public override bool CanWrite => false;
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
    public override int Read(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _ct.ThrowIfCancellationRequested();
        if (buffer.IsEmpty) return 0;
        if (_offset == _count)
        {
            _offset = _count = 0;
            // A sufficiently large consumer buffer does not need the staging array.
            if (buffer.Length >= DecodedChunk) return Fill(buffer[..DecodedChunk]);
            _count = Fill(_decoded.AsSpan(0, DecodedChunk));
            if (_count == 0) return 0;
        }
        int count = Math.Min(buffer.Length, _count - _offset);
        _decoded.AsSpan(_offset, count).CopyTo(buffer);
        _offset += count;
        return count;
    }

    private int Fill(Span<byte> output)
    {
        int used = 0;
        while (used < Chunk && !_ended)
        {
            _ct.ThrowIfCancellationRequested();
            if (_inputOffset == _inputCount)
            {
                switch (_reader.NodeType)
                {
                    case XmlNodeType.Text:
                    case XmlNodeType.CDATA:
                    case XmlNodeType.Whitespace:
                    case XmlNodeType.SignificantWhitespace:
                        _inputCount = _reader.ReadValueChunk(_input, 0, Chunk);
                        _inputOffset = 0;
                        if (_inputCount != 0) break;
                        _reader.Read();
                        continue;
                    case XmlNodeType.Comment:
                    case XmlNodeType.ProcessingInstruction:
                        _reader.Read();
                        continue;
                    case XmlNodeType.EndElement when _reader.Depth == _depth:
                        _ended = true;
                        _reader.Read();
                        continue;
                    default:
                        throw new InvalidDataException("Invalid KDBX binary XML content.");
                }
            }
            // At most one XML character chunk is inspected per iteration. The
            // common contiguous case is vector-searchable and needs no per-char
            // cancellation, state checks, or copy to the symbol staging buffer.
            ReadOnlySpan<char> input = _input.AsSpan(_inputOffset, _inputCount - _inputOffset);
            int first = input.IndexOfAnyExcept(Whitespace);
            if (first < 0)
            {
                _inputOffset = _inputCount;
                continue;
            }
            _inputOffset += first;
            input = input[first..];
            if (_padded) throw new FormatException("Data after KDBX base64 padding.");
            input = input[..Math.Min(input.Length, Chunk - used)];
            if (input.IndexOfAny(Whitespace) < 0)
            {
                _inputOffset += input.Length;
                if (used == 0 && input.Length == Chunk) return Decode(input, output);
                input.CopyTo(_symbols.AsSpan(used));
                used += input.Length;
            }
            else
            {
                // Whitespace is allowed only for the four original XML/base64
                // whitespace characters. Compact at most Chunk chars at a time.
                foreach (char c in input)
                    if (c is not (' ' or '\t' or '\r' or '\n')) _symbols[used++] = c;
                _inputOffset += input.Length;
            }
        }
        return used == 0 ? 0 : Decode(_symbols.AsSpan(0, used), output);
    }

    private int Decode(ReadOnlySpan<char> symbols, Span<byte> output)
    {
        _ct.ThrowIfCancellationRequested();
        try
        {
            if (!Convert.TryFromBase64Chars(symbols, output, out int count))
                throw new FormatException("Invalid KDBX base64 data.");
            if (count > _limit - _total)
                throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX encoded binary exceeds its size limit.");
            _padded = symbols[^1] == '=';
            _total += count;
            return count;
        }
        catch
        {
            // The converter may have written a prefix before rejecting input.
            CryptographicOperations.ZeroMemory(output);
            throw;
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            ArrayPool<char>.Shared.Return(_input, clearArray: true);
            ArrayPool<char>.Shared.Return(_symbols, clearArray: true);
            CryptographicOperations.ZeroMemory(_decoded);
            ArrayPool<byte>.Shared.Return(_decoded);
        }
        base.Dispose(disposing);
    }
}

// XmlWriter retains the base64 remainder across calls; ending the XML element
// finalizes padding. GZip can therefore write directly to this adapter.
internal sealed class XmlBinaryWriteStream(XmlWriter writer, CancellationToken ct) : ForwardStream
{
    private byte[]? _scratch;
    private bool _disposed;
    public override bool CanRead => false;
    public override bool CanWrite => !_disposed;
    public override void Write(byte[] buffer, int offset, int count)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();
        writer.WriteBase64(buffer, offset, count);
    }
    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();
        byte[] scratch = _scratch ??= ArrayPool<byte>.Shared.Rent(64 * 1024);
        while (!buffer.IsEmpty)
        {
            int count = Math.Min(buffer.Length, 64 * 1024);
            buffer[..count].CopyTo(scratch);
            Write(scratch, 0, count);
            buffer = buffer[count..];
        }
    }
    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            if (_scratch is { } scratch)
            {
                _scratch = null;
                CryptographicOperations.ZeroMemory(scratch);
                ArrayPool<byte>.Shared.Return(scratch);
            }
        }
        base.Dispose(disposing);
    }
}
