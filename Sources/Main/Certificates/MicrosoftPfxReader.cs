using System.Security.Cryptography;
using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>
    /// Reads a PFX file with the algorithms of .NET, without Bouncy Castle. The older encryption of PFX files (3DES, RC2) needs a
    /// platform that still has these ciphers; <see cref="BouncyCastlePfxReader"/> has its own.
    /// </summary>
    public sealed class MicrosoftPfxReader : AbstractPfxReader
    {
        private protected override void DeriveKey(PfxKeyPurpose purpose, HashAlgorithmName hash, ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int iterations, Span<byte> key)
        {
            Pkcs12KeyDerivation.DeriveKey(purpose, hash, password, salt, iterations, key);
        }

        private protected override void DerivePbkdf2Key(HashAlgorithmName hash, ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int iterations, Span<byte> key)
        {
            Rfc2898DeriveBytes.Pbkdf2(password, salt, key, iterations, hash);
        }

        private protected override void ComputeMac(HashAlgorithmName hash, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, Span<byte> mac)
        {
            CryptographicOperations.HmacData(hash, key, data, mac);
        }

        private protected override void Decrypt(PfxCipher cipher, ReadOnlySpan<byte> key, ReadOnlySpan<byte> initializationVector, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
        {
            try
            {
                using SymmetricAlgorithm algorithm = cipher switch
                {
                    PfxCipher.Aes => Aes.Create(),
#pragma warning disable CA5350, CA5351 // read only: files of other programs have these ciphers
                    PfxCipher.TripleDes => TripleDES.Create(),
                    _ => RC2.Create()
#pragma warning restore CA5350, CA5351
                };

                algorithm.SetKey(key);
                algorithm.DecryptCbc(ciphertext, initializationVector, plaintext, PaddingMode.None);
            }
            catch (Exception exception) when (exception is CryptographicException or PlatformNotSupportedException)
            {
                // not the data: it is whole blocks, and nothing looks at a padding here
                throw UnsupportedPlatformException.PfxCipher(cipher.ToString(), exception);
            }
        }
    }
}
