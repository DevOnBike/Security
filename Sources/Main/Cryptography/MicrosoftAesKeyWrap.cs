#if NET11_0_OR_GREATER
using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// AES Key Wrap with Padding (RFC 5649, NIST SP 800-38F KWP) using the
    /// platform-native API introduced in .NET 11 (<c>Aes.EncryptKeyWrapPadded</c>).
    /// Available only on the net11.0 target; on net10.0 use <see cref="BouncyCastleAesKeyWrap"/>.
    /// </summary>
    public sealed class MicrosoftAesKeyWrap : IKeyWrapper
    {
        /// <inheritdoc />
        public byte[] Wrap(ReadOnlySpan<byte> kek, ReadOnlySpan<byte> keyToWrap)
        {
            using var aes = Aes.Create();

            aes.SetKey(kek);

            return aes.EncryptKeyWrapPadded(keyToWrap);
        }

        /// <inheritdoc />
        public byte[] Unwrap(ReadOnlySpan<byte> kek, ReadOnlySpan<byte> wrapped)
        {
            using var aes = Aes.Create();

            aes.SetKey(kek);

            // the unwrapped key: moved into an array that never moves; the array of the platform is wiped
            return SecretBytes.Own(aes.DecryptKeyWrapPadded(wrapped));
        }
    }
}
#endif
