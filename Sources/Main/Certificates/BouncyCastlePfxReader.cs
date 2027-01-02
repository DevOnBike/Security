using System.Security.Cryptography;
using DevOnBike.Heimdall.Primitives;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>
    /// Reads a PFX file with the algorithms of Bouncy Castle, the same on each platform. Bouncy Castle keeps the password and the
    /// keys derived from it in objects that nobody wipes, but not the private key.
    /// </summary>
    public sealed class BouncyCastlePfxReader : AbstractPfxReader
    {
        private protected override void DeriveKey(PfxKeyPurpose purpose, HashAlgorithmName hash, ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int iterations, Span<byte> key)
        {
            using var secret = new SafeByteArray(SecretBytes.Copy(password));

            var generator = new Pkcs12ParametersGenerator(Digest(hash));
            var bits = 8 * key.Length;

            generator.Init(secret, salt.ToArray(), iterations);

            // "AES" is a name for plain key bytes here: another name can change them (3DES sets the parity)
            using var derived = new SafeByteArray(SecretBytes.Own(purpose switch
            {
                PfxKeyPurpose.Mac => ((KeyParameter)generator.GenerateDerivedMacParameters(bits)).GetKey(),
                PfxKeyPurpose.Encryption => ((KeyParameter)generator.GenerateDerivedParameters("AES", bits)).GetKey(),
                _ => ((ParametersWithIV)generator.GenerateDerivedParameters("AES", 128, bits)).GetIV()
            }));

            derived.ReadOnlySpan.CopyTo(key);
        }

        private protected override void DerivePbkdf2Key(HashAlgorithmName hash, ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int iterations, Span<byte> key)
        {
            using var secret = new SafeByteArray(SecretBytes.Copy(password));

            var generator = new Pkcs5S2ParametersGenerator(Digest(hash));

            generator.Init(secret, salt.ToArray(), iterations);

            using var derived = new SafeByteArray(SecretBytes.Own(((KeyParameter)generator.GenerateDerivedParameters("AES", 8 * key.Length)).GetKey()));

            derived.ReadOnlySpan.CopyTo(key);
        }

        private protected override void ComputeMac(HashAlgorithmName hash, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, Span<byte> mac)
        {
            var hmac = new HMac(Digest(hash));

            hmac.Init(new KeyParameter(key));
            hmac.BlockUpdate(data);
            hmac.DoFinal(mac);
        }

        private protected override void Decrypt(PfxCipher cipher, ReadOnlySpan<byte> key, ReadOnlySpan<byte> initializationVector, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
        {
            using var copy = new SafeByteArray(SecretBytes.Copy(key)); // two of the three classes take an array

            // block by block into the buffer of the caller: a padded cipher of this library keeps the last blocks of the plaintext
            var mode = new CbcBlockCipher(cipher switch
            {
                PfxCipher.Aes => new AesEngine(),
                PfxCipher.TripleDes => new DesEdeEngine(),
                _ => new RC2Engine()
            });

            ICipherParameters parameters = cipher switch
            {
                PfxCipher.Aes => new KeyParameter(key),
                PfxCipher.TripleDes => new DesEdeParameters(copy),
                _ => new RC2Parameters(copy, 8 * key.Length)
            };

            mode.Init(false, new ParametersWithIV(parameters, initializationVector));

            for (var offset = 0; offset < ciphertext.Length; offset += mode.GetBlockSize())
            {
                mode.ProcessBlock(ciphertext[offset..], plaintext[offset..]);
            }
        }

        private static IDigest Digest(HashAlgorithmName hash)
        {
            return hash.Name switch
            {
                nameof(HashAlgorithmName.SHA1) => new Sha1Digest(),
                nameof(HashAlgorithmName.SHA256) => new Sha256Digest(),
                nameof(HashAlgorithmName.SHA384) => new Sha384Digest(),
                _ => new Sha512Digest()
            };
        }
    }
}
