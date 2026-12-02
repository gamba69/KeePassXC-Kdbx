namespace KeePassXC.Kdbx;

/// <summary>Host-provided HMAC-SHA1 challenge-response transport for KeePassXC-compatible hardware slots.</summary>
/// <remarks>Implementations own device discovery, touch prompts, timeouts and synchronization. The library borrows the provider and never disposes it.</remarks>
public interface IKdbxChallengeResponseProvider
{
    /// <summary>Writes exactly 20 raw response bytes into the supplied buffer, returning false on device failure.</summary>
    /// <param name="challenge">The unmodified database challenge. The host applies the device-specific challenge framing.</param>
    /// <param name="response">A 20-byte destination, valid only during the call.</param>
    /// <param name="cancellationToken">Cooperative cancellation token.</param>
    /// <returns>True only if the complete response was obtained successfully.</returns>
    bool TryRespond(ReadOnlySpan<byte> challenge, Span<byte> response, CancellationToken cancellationToken);
}
