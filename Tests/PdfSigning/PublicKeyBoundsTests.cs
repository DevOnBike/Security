using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.PdfSigning;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// The bound on the public key of a certificate from outside, at each of its edges. The tests of the validators and
    /// of the time-stamp clients show that the bound is applied before a CMS library gets the key.
    /// </summary>
    public class PublicKeyBoundsTests
    {
        private const string Whose = "The signer's";

        private static string Check(byte[] subjectPublicKeyInfo)
        {
            // through a certificate, as the library gets it, and through the three parts: both must say the same
            using var certificate = X509CertificateLoader.LoadCertificate(CmsForge.CertificateWithKey(TestCertificates.Rsa, subjectPublicKeyInfo));

            var parts = HostileKeys.Parts(subjectPublicKeyInfo);
            var fromCertificate = PublicKeyBounds.Error(certificate, Whose);

            Assert.Equal(PublicKeyBounds.Error(parts.Algorithm, parts.Parameters, parts.Key, Whose), fromCertificate);

            return fromCertificate;
        }

        [Theory]
        [InlineData(2048, 17, null)]
        [InlineData(8192, 17, null)]
        [InlineData(8193, 17, "The signer's RSA key has 8193 bits (at most 8192 are verified).")]
        [InlineData(16384, 17, "The signer's RSA key has 16384 bits (at most 8192 are verified).")]
        [InlineData(2048, 256, null)]
        [InlineData(2048, 257, "The signer's RSA key has a public exponent of 257 bits (at most 256 are verified).")]
        [InlineData(8192, 8191, "The signer's RSA key has a public exponent of 8191 bits (at most 256 are verified).")]
        public void AnRsaKey_Should_BeRefusedAboveTheLimits_UnderBothIdentifiers(int bits, int exponentBits, string expected)
        {
            Assert.Equal(expected, Check(HostileKeys.Rsa(bits, exponentBits)));
            Assert.Equal(expected, Check(HostileKeys.Rsa(bits, exponentBits, HostileKeys.RsaPssOid)));
        }

        [Theory]
        [InlineData(1024, 160, 2, 2, null)]
        [InlineData(3072, 256, 2, 2, null)]
        [InlineData(3072, 256, 3072, 3072, null)]
        [InlineData(3073, 256, 2, 2, "The signer's DSA key has primes of 3073 and 256 bits (at most 3072 and 256 are verified).")]
        [InlineData(3072, 257, 2, 2, "The signer's DSA key has primes of 3072 and 257 bits (at most 3072 and 256 are verified).")]
        [InlineData(16384, 16383, 2, 2, "The signer's DSA key has primes of 16384 and 16383 bits (at most 3072 and 256 are verified).")]
        [InlineData(2048, 256, 2049, 2, "The signer's DSA key has a generator or a public value that is longer than its prime.")]
        [InlineData(2048, 256, 2, 2049, "The signer's DSA key has a generator or a public value that is longer than its prime.")]
        public void ADsaKey_Should_BeRefusedAboveTheLimits(int pBits, int qBits, int gBits, int yBits, string expected) =>
            Assert.Equal(expected, Check(HostileKeys.Dsa(pBits, qBits, gBits, yBits)));

        [Fact]
        public void AnEcKey_Should_PassOnlyWhenItNamesItsCurve()
        {
            const string refused = "The signer's EC key does not name its curve (a curve that the key states itself is not verified).";

            Assert.Null(PublicKeyBounds.Error(TestCertificates.Ecdsa, Whose));

            var named = TestCertificates.Ecdsa.PublicKey;

            Assert.Null(PublicKeyBounds.Error(named.Oid.Value, named.EncodedParameters.RawData, named.EncodedKeyValue.RawData, Whose));
            Assert.Equal(refused, PublicKeyBounds.Error(named.Oid.Value, [.. named.EncodedParameters.RawData, 0], named.EncodedKeyValue.RawData, Whose));

            Assert.Equal(refused, Check(HostileKeys.EcWithACurveOfItsOwn()));
            Assert.Equal(refused, Check(HostileKeys.EcWithoutParameters()));
        }

        [Fact]
        public void AKeyThatCannotBeRead_Should_BeRefused()
        {
            Assert.Equal("The signer's DSA key cannot be read.", Check(HostileKeys.DsaWithoutParameters()));

            var rsa = HostileKeys.Parts(HostileKeys.Rsa(2048, 17));

            Assert.Null(PublicKeyBounds.Error(rsa.Algorithm, rsa.Parameters, rsa.Key, Whose));
            Assert.Equal("The signer's RSA key cannot be read.", PublicKeyBounds.Error(rsa.Algorithm, rsa.Parameters, rsa.Key[..^1], Whose));
            Assert.Equal("The signer's RSA key cannot be read.", PublicKeyBounds.Error(rsa.Algorithm, rsa.Parameters, [.. rsa.Key, 0], Whose));
            Assert.Equal("The signer's RSA key cannot be read.", PublicKeyBounds.Error(rsa.Algorithm, rsa.Parameters, null, Whose));

            var dsa = HostileKeys.Parts(HostileKeys.Dsa(2048, 256));

            Assert.Null(PublicKeyBounds.Error(dsa.Algorithm, dsa.Parameters, dsa.Key, Whose));
            Assert.Equal("The signer's DSA key cannot be read.", PublicKeyBounds.Error(dsa.Algorithm, [.. dsa.Parameters, 0], dsa.Key, Whose));
            Assert.Equal("The signer's DSA key cannot be read.", PublicKeyBounds.Error(dsa.Algorithm, dsa.Parameters, [.. dsa.Key, 0], Whose));
        }

        [Theory]
        [InlineData("1.3.101.112", true)]                // Ed25519
        [InlineData("1.3.101.113", true)]                // Ed448
        [InlineData("2.16.840.1.101.3.4.3.17", true)]    // ML-DSA-44
        [InlineData("2.16.840.1.101.3.4.3.31", true)]    // the last SLH-DSA parameter set
        [InlineData("2.16.840.1.101.3.4.3.16", false)]
        [InlineData("2.16.840.1.101.3.4.3.32", false)]
        [InlineData("1.2.840.113549.1.3.1", false)]      // Diffie-Hellman
        [InlineData("1.2.840.10046.2.1", false)]         // Diffie-Hellman, X9.42
        [InlineData("1.3.101.110", false)]               // X25519
        [InlineData(null, false)]
        public void OnlyTheTypesThatAreVerified_Should_Pass(string algorithm, bool accepted)
        {
            var error = PublicKeyBounds.Error(algorithm, null, [1, 2, 3], Whose);

            if (accepted)
            {
                Assert.Null(error);
            }
            else
            {
                Assert.Equal($"The signer's key is of the type {algorithm ?? "(none)"}, which is not verified (RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA and DSA are).", error);
            }
        }

        [Fact]
        public void TheCertificatesOfTheTests_Should_Pass_AndADiffieHellmanCertificateShouldNot()
        {
            Assert.Null(PublicKeyBounds.Error(TestCertificates.Rsa, Whose));
            Assert.Null(PublicKeyBounds.Error(TestCertificates.Ecdsa, Whose));
            Assert.Contains("1.2.840.113549.1.3.1", Check(HostileKeys.DiffieHellman(2048)), StringComparison.Ordinal);
        }

        [Theory]
        [InlineData(new byte[0], 0)]
        [InlineData(new byte[] { 0 }, 0)]
        [InlineData(new byte[] { 1 }, 1)]
        [InlineData(new byte[] { 0, 0x80 }, 8)]
        [InlineData(new byte[] { 0x01, 0x00 }, 9)]
        [InlineData(new byte[] { 0xFF, 0xFF }, 16)]
        public void Bits_Should_CountFromTheFirstSetBit(byte[] integer, int expected) =>
            Assert.Equal(expected, PublicKeyBounds.Bits(integer));

        // The key of the authority is refused before the token is verified, and the content of the token is not yet
        // read then: a token whose content cannot be read must get the same answer about its key, without a time.
        [Fact]
        public void UnfitSignerOf_Should_ReportTheKey_AlsoWhenTheContentOfTheTokenCannotBeRead()
        {
            const string sha256 = "2.16.840.1.101.3.4.2.1";

            var authority = TestCertificates.CreateTimestampAuthority("CN=Unfit Key TSA");
            var presented = CmsForge.CertificateWithKey(authority, HostileInputTests.CostlyKey(HostileInputTests.CostlyKeyNames[0]), timestamping: true);
            var time = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
            var token = CmsForge.TimestampToken(authority, SHA256.HashData("signature value"u8), sha256, sha256, time, presented);

            using var loaded = X509CertificateLoader.LoadCertificate(presented);

            var expected = PublicKeyBounds.Error(loaded, "The authority's");

            Assert.NotNull(expected);

            // control: the token of the authority with its own certificate has a key that passes
            Assert.Null(PublicKeyBounds.UnfitSignerOf(CmsForge.TimestampToken(authority, SHA256.HashData("signature value"u8), sha256, sha256, time), "The authority's"));

            var readable = PublicKeyBounds.UnfitSignerOf(token, "The authority's");
            var unreadable = PublicKeyBounds.UnfitSignerOf(CmsForge.WithContent(token, [0x30, 0x03, 0x02, 0x01]), "The authority's");

            Assert.NotNull(readable);
            Assert.Equal(expected, readable.Error);
            Assert.Equal(time, readable.Time);
            Assert.Equal(presented, readable.Certificate.RawData);

            Assert.NotNull(unreadable);
            Assert.Equal(expected, unreadable.Error);
            Assert.Equal(default, unreadable.Time);
            Assert.Equal(presented, unreadable.Certificate.RawData);
        }
    }
}
