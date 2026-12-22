namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Deterministic key wrapping (NIST SP 800-38F): protects a key with a key-encryption key (KEK)
    /// without needing a nonce. Intended for wrapping key material only, not general data.
    /// <para>
    /// Both implementations are AES Key Wrap with Padding (KWP, RFC 5649) and byte-compatible:
    /// <see cref="BouncyCastleAesKeyWrap"/> in every build, <c>MicrosoftAesKeyWrap</c> in the net11.0 build only.
    /// The KEK is an AES key; the key to wrap need not be a multiple of 8 bytes long.
    /// </para>
    /// </summary>
    public interface IKeyWrapper
    {
        /// <summary>
        /// Wraps <paramref name="keyToWrap"/> under <paramref name="kek"/>.
        /// </summary>
        byte[] Wrap(ReadOnlySpan<byte> kek, ReadOnlySpan<byte> keyToWrap);

        /// <summary>
        /// Unwraps <paramref name="wrapped"/> under <paramref name="kek"/>.
        /// Throws when the integrity check fails or the input cannot be a wrapped key. The exception type depends on
        /// the implementation: <see cref="Org.BouncyCastle.Crypto.InvalidCipherTextException"/> from the Bouncy Castle
        /// class; <see cref="System.Security.Cryptography.CryptographicException"/>, or <see cref="ArgumentException"/>
        /// for an input of an impossible length, from the .NET class.
        /// </summary>
        byte[] Unwrap(ReadOnlySpan<byte> kek, ReadOnlySpan<byte> wrapped);
    }
}
