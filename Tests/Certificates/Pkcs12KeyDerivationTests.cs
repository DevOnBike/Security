using System.Security.Cryptography;
using DevOnBike.Heimdall.Certificates;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Security.Tests.Certificates
{
    /// <summary>
    /// The key derivation of RFC 7292, appendix B.2. The RFC has no test vectors; these are the ones of OpenSSL
    /// (<c>test/recipes/30-test_evp_data/evppbe_pkcs12.txt</c>, passwords "smeg" and "queeg") and one of the Go project
    /// (<c>golang.org/x/crypto/pkcs12/pbkdf_test.go</c>, password "sesame").
    /// </summary>
    public sealed class Pkcs12KeyDerivationTests
    {
        [Theory]
        [InlineData("0073006D006500670000", "0A58CF64530D823F", 1, 1, "8AAAE6297B6CB04642AB5B077851284EB7128F1A2A7FBCA3")]
        [InlineData("0073006D006500670000", "0A58CF64530D823F", 2, 1, "79993DFE048D3B76")]
        [InlineData("0073006D006500670000", "3D83C0E4546AC140", 3, 1, "8D967D88F6CAA9D714800AB3D48051D63F73A312")]
        [InlineData("007100750065006500670000", "1682C0FC5B3F7EC5", 1, 1000, "483DD6E919D7DE2E8E648BA8F862F3FBFBDC2BCB2C02957F")]
        [InlineData("007100750065006500670000", "1682C0FC5B3F7EC5", 2, 1000, "9D461D1B00355C50")]
        [InlineData("007100750065006500670000", "263216FCC2FAB31C", 3, 1000, "5EC4C7A80DF652294C3925B6489A7AB857C83476")]
        [InlineData("0073006500730061006D00650000", "FFFFFFFFFFFFFFFF", 1, 2048, "7CD9FD3E2B3BE7691A44E3BEF0F9EA0FB9B897D4E325D9D1")]
        public void KnownAnswers(string password, string salt, int purpose, int iterations, string expected)
        {
            var key = new byte[expected.Length / 2];

            Pkcs12KeyDerivation.DeriveKey((PfxKeyPurpose)purpose, HashAlgorithmName.SHA1, Convert.FromHexString(password), Convert.FromHexString(salt), iterations, key);

            Assert.Equal(expected, Convert.ToHexString(key));
        }

        // lengths around each block: no password, a salt of more than one block, a key of several hashes
        [Theory]
        [InlineData("SHA1")]
        [InlineData("SHA256")]
        [InlineData("SHA384")]
        [InlineData("SHA512")]
        public void Implementations_Compare_ShouldWork(string name)
        {
            // Arrange
            var random = new Random(7292);
            var hash = new HashAlgorithmName(name);

            for (var round = 0; round < 300; round++)
            {
                var password = new byte[random.Next(4) == 0 ? 0 : 2 * random.Next(1, 140)];
                var salt = new byte[random.Next(4) == 0 ? 8 : random.Next(0, 300)];
                var key = new byte[random.Next(1, 200)];
                var iterations = random.Next(1, 5);

                random.NextBytes(password);
                random.NextBytes(salt);

                // high bytes make carries over the whole block
                if (round % 3 == 0)
                {
                    salt.AsSpan().Fill(0xFF);
                    password.AsSpan().Fill(0xFF);
                }

                IDigest digest = name switch { "SHA1" => new Sha1Digest(), "SHA256" => new Sha256Digest(), "SHA384" => new Sha384Digest(), _ => new Sha512Digest() };
                var generator = new Pkcs12ParametersGenerator(digest);

                generator.Init(password, salt, iterations);

                // Act
                Pkcs12KeyDerivation.DeriveKey(PfxKeyPurpose.Encryption, hash, password, salt, iterations, key);

                // Assert
                Assert.Equal(((KeyParameter)generator.GenerateDerivedParameters("AES", 8 * key.Length)).GetKey(), key);
            }
        }
    }
}
