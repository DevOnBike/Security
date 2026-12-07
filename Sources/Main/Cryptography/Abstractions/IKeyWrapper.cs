namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Deterministic key wrapping (NIST SP 800-38F): protects a key with a key-encryption key (KEK)
    /// without needing a nonce. Intended for wrapping key material only, not general data.
    /// </summary>
    public interface IKeyWrapper
    {
        /// <summary>
        /// Wraps <paramref name="keyToWrap"/> under <paramref name="kek"/>.
        /// </summary>
        byte[] Wrap(ReadOnlySpan<byte> kek, ReadOnlySpan<byte> keyToWrap);

        /// <summary>
        /// Unwraps <paramref name="wrapped"/> under <paramref name="kek"/>.
        /// Throws a cryptographic exception when the integrity check fails.
        /// </summary>
        byte[] Unwrap(ReadOnlySpan<byte> kek, ReadOnlySpan<byte> wrapped);
    }
}
