using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;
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

            // Bouncy Castle takes an array: the key is copied once, into an array that never moves, and wiped there
            var input = SecretBytes.Copy(keyToWrap);

            try
            {
                return engine.Wrap(input, 0, input.Length);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(input);
            }
        }

        /// <inheritdoc />
        public byte[] Unwrap(ReadOnlySpan<byte> kek, ReadOnlySpan<byte> wrapped)
        {
            var engine = new AesWrapPadEngine();

            engine.Init(false, new KeyParameter(kek));

            var input = wrapped.ToArray();

            // the unwrapped key: moved into an array that never moves; the array of Bouncy Castle is wiped
            return SecretBytes.Own(engine.Unwrap(input, 0, input.Length));
        }
    }
}
