using System.Security.Cryptography;
using System.Runtime.ExceptionServices;
using System.Buffers;
using System.Text;

namespace KeePassXC.Kdbx;

// Wrappers deliberately leave their underlying stream open. Completion of a block
// stream is explicit: a failed write must never emit a successful terminator.
internal abstract class ForwardStream : Stream
{
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override void Flush() { }
}

internal sealed class BudgetWriteStream(Stream target, long limit, CancellationToken ct, Action<long>? progress = null) : ForwardStream
{
    private long _total;
    public override bool CanRead => false;
    public override bool CanWrite => true;
    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ct.ThrowIfCancellationRequested();
        if (buffer.Length > limit - _total) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX output budget exceeded.");
        target.Write(buffer);
        _total += buffer.Length;
        progress?.Invoke(_total);
    }
    public override void Flush() => target.Flush();
}

internal sealed class BlockReadStream : ForwardStream
{
    private readonly Stream _source;
    private readonly byte[]? _hmacKey;
    private readonly KdbxResourceLimits _limits;
    private readonly CancellationToken _ct;
    private readonly BinaryReader _reader;

    internal BlockReadStream(Stream source, byte[]? hmacKey, KdbxResourceLimits limits, CancellationToken ct)
    {
        _source = source;
        _hmacKey = hmacKey;
        _limits = limits;
        _ct = ct;
        _reader = new BinaryReader(source, Encoding.UTF8, leaveOpen: true);
    }
    private byte[] _block = [];
    private int _offset, _length;
    private ulong _index;
    private long _total;
    private bool _ended, _disposed, _faulted;
    public override bool CanRead => !_disposed && !_faulted;
    public override bool CanWrite => false;
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
    public override int Read(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _ct.ThrowIfCancellationRequested();
        if (_faulted) throw new InvalidDataException("KDBX block stream has failed.");
        if (buffer.IsEmpty) return 0;
        if (_offset == _length && !_ended)
        {
            try { NextBlock(); }
            catch
            {
                _faulted = true;
                CryptographicOperations.ZeroMemory(_block.AsSpan(0, _length));
                _offset = _length = 0;
                throw;
            }
        }
        if (_ended) return 0;
        int count = Math.Min(buffer.Length, _length - _offset);
        _block.AsSpan(_offset, count).CopyTo(buffer);
        _offset += count;
        return count;
    }
    private void NextBlock()
    {
        CryptographicOperations.ZeroMemory(_block.AsSpan(0, _length));
        _offset = _length = 0;
        if (_index >= (ulong)_limits.MaxBlocks) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX block count limit exceeded.");
        if (_hmacKey is null && _reader.ReadUInt32() != _index) throw new InvalidDataException("Invalid KDBX 3 block index.");
        byte[] tag = BoundedInput.ReadExactly(_reader, 32, 32);
        uint size = _reader.ReadUInt32();
        long budget = _hmacKey is null ? _limits.MaxPayloadBytes : _limits.MaxFileBytes;
        if (size > _limits.MaxBlockBytes || size > budget - _total) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX block budget exceeded.");
        if (size > _block.Length)
        {
            ReturnBlock();
            _block = ArrayPool<byte>.Shared.Rent((int)size);
        }
        _length = (int)size;
        var data = _block.AsSpan(0, _length);
        try
        {
            _reader.BaseStream.ReadExactly(data);
            byte[] expected = _hmacKey is not null ? BlockAuthentication.Compute(_index, data, _hmacKey) : size == 0 ? new byte[32] : SHA256.HashData(data);
            if (!CryptographicOperations.FixedTimeEquals(tag, expected))
            {
                if (_hmacKey is null && size == 0) throw new InvalidDataException("Invalid KDBX 3 terminator.");
                throw KdbxFailure.Mark(KdbxErrorCode.Integrity, "KDBX block authentication failed.");
            }
            _index++;
            _total += size;
            if (size == 0)
            {
                _ended = true;
                if (_source.ReadByte() != -1) throw new InvalidDataException("Trailing KDBX block data.");
            }
        }
        catch { CryptographicOperations.ZeroMemory(data); _length = 0; throw; }
    }
    internal void RequireEnd()
    {
        if (ReadByte() != -1 || !_ended)
        {
            _faulted = true;
            CryptographicOperations.ZeroMemory(_block.AsSpan(0, _length));
            _offset = _length = 0;
            throw new InvalidDataException("Trailing or incomplete KDBX block stream.");
        }
    }
    private void ReturnBlock()
    {
        if (_block.Length == 0) return;
        CryptographicOperations.ZeroMemory(_block);
        ArrayPool<byte>.Shared.Return(_block);
        _block = [];
    }
    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed) { _disposed = true; ReturnBlock(); _length = _offset = 0; _reader.Dispose(); }
        base.Dispose(disposing);
    }
}

internal sealed class BlockWriteStream : ForwardStream
{
    private readonly BinaryWriter _writer;
    private readonly byte[]? _hmacKey;
    private readonly KdbxResourceLimits _limits;
    private readonly CancellationToken _ct;
    private readonly byte[] _buffer;
    private readonly int _capacity;
    private int _used;
    private ulong _index;
    private long _total;
    private bool _completed, _disposed;
    private ExceptionDispatchInfo? _failure;
    public BlockWriteStream(Stream target, byte[]? hmacKey, KdbxResourceLimits limits, CancellationToken ct)
    {
        _writer = new(target, Encoding.UTF8, leaveOpen: true);
        _hmacKey = hmacKey;
        _limits = limits;
        _ct = ct;
        _capacity = Math.Min(1024 * 1024, limits.MaxBlockBytes);
        _buffer = ArrayPool<byte>.Shared.Rent(_capacity);
    }
    public override bool CanRead => false;
    public override bool CanWrite => !_completed && !_disposed && _failure is null;
    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _failure?.Throw();
        if (_completed) throw new InvalidOperationException("Block stream is complete.");
        _ct.ThrowIfCancellationRequested();
        try
        {
            long budget = _hmacKey is null ? _limits.MaxPayloadBytes : _limits.MaxFileBytes;
            if (buffer.Length > budget - _total) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX block budget exceeded.");
            _total += buffer.Length;
            while (!buffer.IsEmpty)
            {
                _ct.ThrowIfCancellationRequested();
                int count = Math.Min(buffer.Length, _capacity - _used);
                buffer[..count].CopyTo(_buffer.AsSpan(_used));
                _used += count;
                buffer = buffer[count..];
                if (_used == _capacity) Emit(_used);
            }
        }
        catch (Exception error) { Fail(error); throw; }
    }
    private void Emit(int count)
    {
        _ct.ThrowIfCancellationRequested();
        // Always reserve a slot for the terminator.
        if (_index >= (ulong)_limits.MaxBlocks || (count != 0 && _index + 1 >= (ulong)_limits.MaxBlocks))
            throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX block count limit exceeded.");
        var data = _buffer.AsSpan(0, count);
        if (_hmacKey is null)
        {
            _writer.Write((uint)_index);
            _writer.Write(count == 0 ? new byte[32] : SHA256.HashData(data));
        }
        else _writer.Write(BlockAuthentication.Compute(_index, data, _hmacKey));
        _writer.Write(count);
        _writer.Write(data);
        CryptographicOperations.ZeroMemory(data);
        _used = 0;
        _index++;
    }
    internal void Complete()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _failure?.Throw();
        if (_completed) throw new InvalidOperationException("Block stream is complete.");
        _ct.ThrowIfCancellationRequested();
        try
        {
            if (_used != 0) Emit(_used);
            Emit(0);
            _writer.Flush();
            _completed = true;
        }
        catch (Exception error) { Fail(error); throw; }
    }
    private void Fail(Exception error)
    {
        _failure = ExceptionDispatchInfo.Capture(error);
        CryptographicOperations.ZeroMemory(_buffer);
        _used = 0;
    }
    public override void Flush()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _failure?.Throw();
        try { _writer.Flush(); }
        catch (Exception error) { Fail(error); throw; }
    }
    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            CryptographicOperations.ZeroMemory(_buffer);
            ArrayPool<byte>.Shared.Return(_buffer);
            if (_failure is null) _writer.Dispose();
        }
        base.Dispose(disposing);
    }
}

// Cipher adapters own the streams passed to them. Shield the block stream from
// premature disposal so the authenticated terminator can be emitted afterwards.
internal sealed class LeaveOpenWriteStream(Stream target) : ForwardStream
{
    public override bool CanRead => false;
    public override bool CanWrite => true;
    public override void Write(byte[] buffer, int offset, int count) => target.Write(buffer, offset, count);
    public override void Write(ReadOnlySpan<byte> buffer) => target.Write(buffer);
    public override void Flush() => target.Flush();
}

internal sealed class BudgetReadStream(Stream source, long limit, CancellationToken ct, Action<long>? progress = null) : ForwardStream
{
    private long _total;
    private bool _faulted;
    public override bool CanRead => !_faulted;
    public override bool CanWrite => false;
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
    public override int Read(Span<byte> buffer)
    {
        ct.ThrowIfCancellationRequested();
        if (_faulted) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX decoded payload stream has failed.");
        if (buffer.IsEmpty) return 0;
        var destination = buffer[..(int)Math.Min(buffer.Length, limit - _total + 1)];
        int count = source.Read(destination);
        if (count > limit - _total)
        {
            _faulted = true;
            CryptographicOperations.ZeroMemory(destination[..count]);
            throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX decoded payload exceeds its size limit.");
        }
        _total += count;
        if (count > 0) progress?.Invoke(_total);
        return count;
    }
}

// Count serialized UTF-16 characters rather than UTF-8 bytes: non-ASCII data
// must not be penalized against the XML character policy.
internal sealed class BudgetTextWriter(TextWriter target, long limit, CancellationToken ct) : TextWriter
{
    private long _total;
    public override Encoding Encoding => target.Encoding;
    private void Charge(int count)
    {
        ct.ThrowIfCancellationRequested();
        if (count > limit - _total) throw KdbxFailure.Mark(KdbxErrorCode.ResourceLimit, "KDBX XML character limit exceeded.");
        _total += count;
    }
    public override void Write(char value) { Charge(1); target.Write(value); }
    public override void Write(char[] buffer, int index, int count) { Charge(count); target.Write(buffer, index, count); }
    public override void Write(string? value) { if (value is not null) { Charge(value.Length); target.Write(value); } }
    public override void Write(ReadOnlySpan<char> buffer) { Charge(buffer.Length); target.Write(buffer); }
    public override void Flush() => target.Flush();
}
