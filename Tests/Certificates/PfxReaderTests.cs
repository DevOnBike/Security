using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DevOnBike.Heimdall.Certificates;
using DevOnBike.Heimdall.Certificates.Abstractions;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.PdfSigning.Abstractions;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Security.Tests.PdfSigning;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace DevOnBike.Security.Tests.Certificates
{
    public sealed class PfxReaderTests
    {
        private static readonly string[] Readers = ["microsoft", "bouncy castle"];

        // what the readers refuse, and the file of the dump test
        private static readonly string[] NotRead = ["openssl-nomac-ec", "openssl-pbmac1-ec", PfxFixtures.ForTheDump];

        public static TheoryData<string, string> Files()
        {
            var rows = new TheoryData<string, string>();

            foreach (var reader in Readers)
            {
                foreach (var fixture in PfxFixtures.All.Where(x => !NotRead.Contains(x.Name)))
                {
                    rows.Add(reader, fixture.Name);
                }
            }

            return rows;
        }

        public static TheoryData<string> BothReaders() => new(Readers);

        [Theory]
        [MemberData(nameof(Files))]
        public void Read_Should_GiveWhatOpenSslFindsInTheFile(string reader, string file)
        {
            // Arrange
            var fixture = PfxFixtures.Get(file);
            using var vault = SecretVault.Create();

            // Act
            using var contents = PfxFixture.Reader(reader).Read(fixture.Bytes, fixture.Secret, vault);

            // Assert
            using var key = contents.PrivateKey.Open();

            Assert.Equal(fixture.KeyHash, Convert.ToHexStringLower(SHA256.HashData(key.Span)));
            Assert.Equal(fixture.CertificateHash, Convert.ToHexStringLower(SHA256.HashData(contents.Certificate.RawData)));
            Assert.False(contents.Certificate.HasPrivateKey);

            // OpenSSL wrote the certificate of the authority into each of its files, and NSS exported it with the key
            var others = contents.AdditionalCertificates.Select(x => x.Subject).ToArray();

            Assert.Equal(file.StartsWith("keytool", StringComparison.Ordinal) ? [] : ["CN=Heimdall PFX test CA"], others);
        }

        // the writer of .NET, with each pair of encryption and hash that it has
        [Theory]
        [InlineData(PbeEncryptionAlgorithm.Aes128Cbc, "SHA256")]
        [InlineData(PbeEncryptionAlgorithm.Aes192Cbc, "SHA384")]
        [InlineData(PbeEncryptionAlgorithm.Aes256Cbc, "SHA512")]
        [InlineData(PbeEncryptionAlgorithm.Aes256Cbc, "SHA1")]
        [InlineData(PbeEncryptionAlgorithm.TripleDes3KeyPkcs12, "SHA1")]
        public void Implementations_Compare_ShouldWork(PbeEncryptionAlgorithm algorithm, string hash)
        {
            // Arrange
            var parameters = new PbeParameters(algorithm, new HashAlgorithmName(hash), 1234);
            using var vault = SecretVault.Create();

            foreach (var certificate in new[] { TestCertificates.Rsa, TestCertificates.Ecdsa })
            {
                var pfx = Pfx(certificate, parameters);

                // Act
                using var platform = new MicrosoftPfxReader().Read(pfx, Utf8("p4ss"), vault);
                using var bouncyCastle = new BouncyCastlePfxReader().Read(pfx, Utf8("p4ss"), vault);

                // Assert
                using var first = platform.PrivateKey.Open();
                using var second = bouncyCastle.PrivateKey.Open();

                Assert.Equal(KeyOfThePlatform(pfx), first.Span.ToArray());
                Assert.True(first.Span.SequenceEqual(second.Span));
                Assert.Equal(certificate.RawData, platform.Certificate.RawData);
                Assert.Equal(certificate.RawData, bouncyCastle.Certificate.RawData);
            }
        }

        // the writer of the system (on Windows its own, elsewhere .NET), and the one of Bouncy Castle, whose files are BER and not DER
        [Theory]
        [MemberData(nameof(BothReaders))]
        public void FilesOfOtherWriters_Should_BeRead(string reader)
        {
            // Arrange
            using var vault = SecretVault.Create();
            var store = new Pkcs12StoreBuilder().Build();
            var key = new AsymmetricKeyEntry(PrivateKeyFactory.CreateKey(PdfSigningWithSecretTests.Pkcs8(TestCertificates.Rsa)));
            using var ber = new MemoryStream();

            store.SetKeyEntry("key", key, [new X509CertificateEntry(new X509CertificateParser().ReadCertificate(TestCertificates.Rsa.RawData))]);
            store.Save(ber, "p4ss".ToCharArray(), new SecureRandom());

            Assert.Equal(0x80, ber.ToArray()[1]); // control: an open length, which DER does not have

            foreach (var pfx in new[] { ber.ToArray(), TestCertificates.Rsa.Export(X509ContentType.Pfx, "p4ss") })
            {
                // Act
                using var contents = PfxFixture.Reader(reader).Read(pfx, Utf8("p4ss"), vault);

                // Assert
                using var open = contents.PrivateKey.Open();
                using var rsa = RSA.Create();

                rsa.ImportPkcs8PrivateKey(open.Span, out _);

                Assert.Equal(TestCertificates.Rsa.RawData, contents.Certificate.RawData);
                Assert.Equal(TestCertificates.Rsa.GetRSAPublicKey()!.ExportRSAPublicKey(), rsa.ExportRSAPublicKey());
            }
        }

        // the purpose: a document is signed with a key that was in a PFX file and never in an object of a certificate
        [Theory]
        [InlineData("microsoft", "openssl-rsa")]
        [InlineData("microsoft", "keytool-ec")]
        [InlineData("bouncy castle", "openssl-rsa")]
        [InlineData("bouncy castle", "keytool-ec")]
        public void TheContents_Should_SignADocument(string reader, string file)
        {
            // Arrange
            var fixture = PfxFixtures.Get(file);
            var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
            using var vault = SecretVault.Create();

            File.WriteAllBytes(path, fixture.Bytes);

            try
            {
                // Act
                using var contents = PfxFixture.Reader(reader).Read(path, fixture.Secret, vault);
                IPdfSigner signer = reader == "microsoft" ? new MicrosoftPdfSigner() : new BouncyCastlePdfSigner();
                var options = new PdfSigningOptions { Certificate = contents.Certificate, PrivateKey = contents.PrivateKey };

                // Assert
                Assert.True(new MicrosoftPdfSignatureValidator().Validate(signer.Sign(TestPdf.Create(), options), TestPdf.IntegrityOnly)[0].IsValid);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Theory]
        [InlineData("microsoft", "openssl-rsa", "Fixture")]
        [InlineData("microsoft", "openssl-rsa", "")]
        [InlineData("microsoft", "openssl-empty-ec", "x")]
        [InlineData("microsoft", "openssl-plain-ec", "x")]
        [InlineData("bouncy castle", "openssl-rsa", "Fixture")]
        [InlineData("bouncy castle", "openssl-rsa", "")]
        [InlineData("bouncy castle", "openssl-empty-ec", "x")]
        [InlineData("bouncy castle", "openssl-plain-ec", "x")]
        public void AWrongPassword_Should_BeRefused(string reader, string file, string password)
        {
            using var vault = SecretVault.Create();

            var refused = Assert.Throws<InvalidPfxException>(() => PfxFixture.Reader(reader).Read(PfxFixtures.Get(file).Bytes, Utf8(password), vault));

            Assert.Equal("The password is wrong, or the PFX file was changed.", refused.Message);
        }

        // two readings of "no password": an empty text, which OpenSSL writes, and nothing at all
        [Theory]
        [MemberData(nameof(BothReaders))]
        public void AFileWithoutAPassword_Should_BeRead_InBothForms(string reader)
        {
            using var vault = SecretVault.Create();
            var safe = PfxWriter.Sequence(PfxWriter.Plain(PfxWriter.Certificate(TestCertificates.Ecdsa.RawData), PfxWriter.PlainKey(PdfSigningWithSecretTests.Pkcs8(TestCertificates.Ecdsa))));

            foreach (var password in new[] { "", null })
            {
                using var contents = PfxFixture.Reader(reader).Read(PfxWriter.File(safe, password), Utf8(""), vault);

                Assert.Equal(TestCertificates.Ecdsa.RawData, contents.Certificate.RawData);
            }

            // control: the second form is for an empty password only
            Assert.Throws<InvalidPfxException>(() => PfxFixture.Reader(reader).Read(PfxWriter.File(safe, null), Utf8("x"), vault));
        }

        [Theory]
        [MemberData(nameof(BothReaders))]
        public void AFormOfProtection_ThatTheReaderDoesNotHave_Should_BeNamed(string reader)
        {
            using var vault = SecretVault.Create();

            var mac = Assert.Throws<UnsupportedAlgorithmException>(() => Read("openssl-pbmac1-ec"));
            var none = Assert.Throws<InvalidPfxException>(() => Read("openssl-nomac-ec"));

            Assert.Contains("1.2.840.113549.1.5.14", mac.Message, StringComparison.Ordinal);
            Assert.Contains("no MAC", none.Message, StringComparison.Ordinal);

            PfxContents Read(string file) => PfxFixture.Reader(reader).Read(PfxFixtures.Get(file).Bytes, PfxFixtures.Get(file).Secret, vault);
        }

        // the identifier of the file is a claim of its writer: it must not join a key to the certificate of another key
        [Theory]
        [MemberData(nameof(BothReaders))]
        public void TheCertificate_Should_BeTheOneWithTheKey_WhateverTheIdentifierSays(string reader)
        {
            // Arrange
            byte[] id = [1];
            using var vault = SecretVault.Create();
            var key = PfxWriter.PlainKey(PdfSigningWithSecretTests.Pkcs8(TestCertificates.Rsa), id);
            var own = PfxWriter.Certificate(TestCertificates.Rsa.RawData);
            var other = PfxWriter.Certificate(TestCertificates.Ecdsa.RawData, id);

            // Act
            using var contents = Read(other, own, key);

            // Assert
            Assert.Equal(TestCertificates.Rsa.RawData, contents.Certificate.RawData);
            Assert.Equal([TestCertificates.Ecdsa.RawData], contents.AdditionalCertificates.Select(x => x.RawData));
            Assert.Contains("no certificate", Assert.Throws<InvalidPfxException>(() => Read(other, key)).Message, StringComparison.Ordinal);

            PfxContents Read(params byte[][] bags) => PfxFixture.Reader(reader).Read(PfxWriter.File(PfxWriter.Sequence(PfxWriter.Plain(bags))), Utf8(PfxWriter.Password), vault);
        }

        // a renewed certificate for the same key: the identifier decides, and the first one without it
        [Theory]
        [MemberData(nameof(BothReaders))]
        public void TwoCertificatesOfOneKey_Should_BeToldApartByTheIdentifier(string reader)
        {
            // Arrange
            using var vault = SecretVault.Create();
            using var ecdsa = TestCertificates.Ecdsa.GetECDsaPrivateKey();
            using var renewed = new CertificateRequest("CN=Renewed", ecdsa, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
            var pkcs8 = PdfSigningWithSecretTests.Pkcs8(TestCertificates.Ecdsa);
            var first = PfxWriter.Certificate(TestCertificates.Ecdsa.RawData, [1]);
            var second = PfxWriter.Certificate(renewed.RawData, [2]);

            // Act
            using var named = Read(first, second, PfxWriter.PlainKey(pkcs8, [2]));
            using var notNamed = Read(first, second, PfxWriter.PlainKey(pkcs8));

            // Assert
            Assert.Equal("CN=Renewed", named.Certificate.Subject);
            Assert.Equal(TestCertificates.Ecdsa.Subject, notNamed.Certificate.Subject);

            PfxContents Read(params byte[][] bags) => PfxFixture.Reader(reader).Read(PfxWriter.File(PfxWriter.Sequence(PfxWriter.Plain(bags))), Utf8(PfxWriter.Password), vault);
        }

        [Theory]
        [MemberData(nameof(BothReaders))]
        public void AnErrorOfTheCaller_Should_BeAnErrorOfTheCaller(string reader)
        {
            var target = PfxFixture.Reader(reader);
            var fixture = PfxFixtures.Get("openssl-rsa");
            using var vault = SecretVault.Create();

            Assert.Throws<ArgumentNullException>(() => target.Read((byte[])null, fixture.Secret, vault));
            Assert.Throws<ArgumentNullException>(() => target.Read(fixture.Bytes, null, vault));
            Assert.Throws<ArgumentNullException>(() => target.Read(fixture.Bytes, fixture.Secret, null));
            Assert.Throws<ArgumentNullException>(() => target.Read((string)null, fixture.Secret, vault));
            Assert.Throws<FileNotFoundException>(() => target.Read(Path.Combine(Path.GetTempPath(), Path.GetRandomFileName()), fixture.Secret, vault));
            Assert.Throws<ArgumentException>(() => target.Read(fixture.Bytes, new Secret([0x66, 0xFF]), vault));
            Assert.Throws<ArgumentException>(() => target.Read(fixture.Bytes, Utf8(new string('x', 1025)), vault));
            Assert.Throws<InvalidPfxException>(() => target.Read(fixture.Bytes, Utf8(new string('x', 1024)), vault)); // wrong, and not too long
            Assert.Throws<ArgumentException>(() => target.Read(fixture.Bytes, new Secret([0xED, 0xA0, 0x80]), vault)); // half of a pair, in UTF-8

            vault.Dispose();

            Assert.Throws<ObjectDisposedException>(() => target.Read(fixture.Bytes, fixture.Secret, vault));
        }

        [Fact]
        public void Dispose_Should_EndTheKeyAndTheCertificates_AndLeaveTheVaultOpen()
        {
            // Arrange
            var fixture = PfxFixtures.Get("openssl-rsa");
            using var vault = SecretVault.Create();
            var contents = new MicrosoftPfxReader().Read(fixture.Bytes, fixture.Secret, vault);

            // Act
            contents.Dispose();
            contents.Dispose();

            // Assert
            Assert.Throws<ObjectDisposedException>(() => contents.PrivateKey.Open());
            Assert.Equal(IntPtr.Zero, contents.Certificate.Handle);
            Assert.Equal(IntPtr.Zero, contents.AdditionalCertificates[0].Handle);

            using var still = vault.Seal([1, 2, 3]);

            Assert.Equal(3, still.Length);
        }

        [Fact]
        public void ThePublicTypes_Should_BeTheOnesThatAUserNeeds()
        {
            var types = typeof(MicrosoftPfxReader).Assembly.GetExportedTypes().Where(x => x.Namespace!.StartsWith("DevOnBike.Heimdall.Certificates", StringComparison.Ordinal));
            var members = typeof(PfxContents).GetMembers(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.DeclaredOnly);

            Assert.Equal(["AbstractPfxReader", "BouncyCastlePfxReader", "IPfxReader", "MicrosoftPfxReader", "PfxContents"], types.Select(x => x.Name).Order(StringComparer.Ordinal));
            Assert.Equal(["AdditionalCertificates", "Certificate", "Dispose", "PrivateKey"], members.Select(x => x.Name).Where(x => !x.StartsWith("get_", StringComparison.Ordinal)).Order(StringComparer.Ordinal));
        }

        internal static ISecret Utf8(string password) => new Secret(Encoding.UTF8.GetBytes(password));

        private static byte[] Pfx(X509Certificate2 certificate, PbeParameters parameters)
        {
            var keys = new Pkcs12SafeContents();
            var certificates = new Pkcs12SafeContents();
            var builder = new Pkcs12Builder();

            keys.AddShroudedKey(Key(certificate), "p4ss", parameters);
            certificates.AddCertificate(certificate);
            builder.AddSafeContentsUnencrypted(keys);
            builder.AddSafeContentsEncrypted(certificates, "p4ss", parameters);
            builder.SealWithMac("p4ss", HashAlgorithmName.SHA512, 77);

            return builder.Encode();
        }

        // not the exported key: on Windows the writer adds attributes to it
        private static byte[] KeyOfThePlatform(byte[] pfx)
        {
            var bag = Pkcs12Info.Decode(pfx, out _).AuthenticatedSafe.SelectMany(x => x.ConfidentialityMode == Pkcs12ConfidentialityMode.None ? x.GetBags() : []).OfType<Pkcs12ShroudedKeyBag>().Single();

            return Pkcs8PrivateKeyInfo.DecryptAndDecode("p4ss", bag.EncryptedPkcs8PrivateKey, out _).Encode();
        }

        private static AsymmetricAlgorithm Key(X509Certificate2 certificate) => (AsymmetricAlgorithm)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey();
    }
}
