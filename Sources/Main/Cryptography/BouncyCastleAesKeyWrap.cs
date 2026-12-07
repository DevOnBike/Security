using DevOnBike.Heimdall.Cryptography.Abstractions;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// AES Key Wrap with Padding (RFC 5649, NIST SP 800-38F KWP) using Bouncy Castle.
    /// Deterministic, nonce-free, with built-in integrity check — the standard way to
    /// wrap a DEK under a KEK. Accepts key material of any length.
    /// Works on every target framework; on .NET 11 see <c>MicrosoftAesKeyWrap</c>
    /// for the platform-native equivalent.
    /// </summary>
    public sealed class BouncyCastleAesKeyWrap : IKeyWrapper
    {
        /// <inheritdoc />
        public byte[] Wrap(ReadOnlySpan<byte> kek, ReadOnlySpan<byte> keyToWrap)
        {
            var engine = new AesWrapPadEngine();

            engine.Init(true, new KeyParameter(kek));

            var input = keyToWrap.ToArray();

            return engine.Wrap(input, 0, input.Length);
        }

        /// <inheritdoc />
        public byte[] Unwrap(ReadOnlySpan<byte> kek, ReadOnlySpan<byte> wrapped)
        {
            var engine = new AesWrapPadEngine();

            engine.Init(false, new KeyParameter(kek));

            var input = wrapped.ToArray();

            return engine.Unwrap(input, 0, input.Length);
        }
    }
}
