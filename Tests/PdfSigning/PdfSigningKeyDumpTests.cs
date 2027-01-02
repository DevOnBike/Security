using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.PdfSigning;
using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// The purpose of <see cref="PdfSigningOptions.PrivateKey"/>, asked of another process that writes a full dump of this
    /// one: after signatures with <see cref="MicrosoftPdfSigner"/>, and after refusals because the certificate has another
    /// key, the dump does not hold the RSA key. On Linux the test is skipped unless glibc overwrites released memory,
    /// because the import of OpenSSL leaves the key there.
    /// </summary>
    /// <remarks>
    /// The key is a throw-away key of this test. It is in the source with a mask, so the process does not hold it in a
    /// readable form before the test, and the expected parts are computed after the dump only. No such test exists for an
    /// EC key: the import of the platform can leave a copy of it, on Windows too. One test does both parts, because the
    /// process holds the expected parts after it.
    /// </remarks>
    [Collection(TimingSensitiveCollection.Name)]
    public sealed class PdfSigningKeyDumpTests
    {
        private const byte Mask = 0x5A;

        private const string MaskedKey =
            "athe5FhbWmpXXFNw3BLcrVdbW1tfWl7YXvJq2F7+WFtaWNhbW1rq69+DmhiexodE9zfaUFOqO24jifRgFLVofo/rOccC8LVw/KSr"
            + "f6NXmn6xmn3bOMVKPtaD9UK74OglkL2xkposSadArQQ3bFvNyx5XiwHFtYhTneB+UNnFjcNjYHQeg1/17pgpMZP19ppZOlrVm3Gm"
            + "6Ywjnd69XIkx1cr3oq0QmfyTrgdDDMU/X247xtOzzkvI76ALymeogR487xVgkZrhqC8KOyYirHlZ6KMnSkkyF4i1jO6pala5lPPl"
            + "0Ru0f1JYc13eT3I94eAikFMkxo78KcYvI4TCUIYGD7foJkpZT8F6padwMpVVCX8ly5WloHJxEXeO6P+lFv6RAngyzmGRWFlbWltY"
            + "2FtaX7AR2IL0udB+jrZPMge38RoviRwevrCJyXJ23WeaJps2bhUMv82LgvxaTDYEPG4jWJsgp/z6psfPKm+Sm4Om/S0Vjbsef6WI"
            + "g4h7fUcff6HVANItaovrEATBOstOVS+mJuUEMXic+eaokvB+QPGwhUqEaRsm9d0SovyB5U0a+kRINSEzGiqjvmIeO+tD/gCLyYP4"
            + "STdD/5nU3yt5AtNm79Ta9I0XOaeeOFTaz4q6eM1TnX4DzLbZTgpyPEZQL3vQ5dqDuGyaa+zvukm9tfzviSAJUCECZKRuWX6SM66Z"
            + "uBcZgE6EkcVvG2OITsXbv0qa2PsFYmlC7AZoMxoPfPaom1jb21qNnWzNblSxO/wrB4VMBcP1kOgpl4xd/1Sz/laaCqmAIuDC2ius"
            + "Y8u4r67aydNcGUXhcV8fC+GM7xbXVq3+e1ixPkamtDcBFEIqBIt+RsQin0LWc7/PUzUWlt2Kd7iHYiEfxP61n3JHCzkk/dSmgjL1"
            + "gmTk9xpemzY0j9ELkxxcIVjb21qL+2zLhTEELDw+24t763t6jlu80zbGdIDUKQCbzT+FPVmROK6HBbc2/9UnnM+kU6NJ1kLci9mC"
            + "5zAvya4/Nt8UafRLYAxJ3848qAkq3rZt9YcuTuvBa7Kxzwp80jfJoJwxp18UbM4Ex3mfjgkcBMtX3kvPqx8aY5cp+7XQXQWcq1jb"
            + "2meQfRqVGtgio0Xt+ofCFuEbC3ScZZyg/G/J8fVA5TOXNPP5XCUAvViMc5KprPxBNv3nBVBf8pnSa2T8oK1kQpy3M2HylUOjAkJn"
            + "xPJt/5fr8Xq6SN8cczpP/5j6y2PcfFTk8GTArfafzu1nfGRJJNSuBPEHyQDTH0iWX44Ql5P9WNvbWuE1aluYUsLV41uSs0CmsfJO"
            + "8kwFN4kaYyVbYyzhFF9qKuRGRLtTKMD6L7Ajqd1VzeHCwEfbxn27H0dCESXGHMd59ghVR1nBJMnf5tsqogaAFjhWDOMpco+xl8bc"
            + "2fng8hGQSBgAxIioeEJo5ODk7T3+BvagsSwl4jOD6KArwyH7WNvbWvTffSyW8xv4RJx4mAcNGx0NNZbs0JvbDplOH9DnSu17Lymy"
            + "fwqudedqgKQ685U+FDIz/20x0dUpWn31H9bQzwF/gtycnMvrAgVqYrRFM8fD/uVRA7Fc1j9nUja7S0y/Tr50rHJB84xVYMHcpajX"
            + "bor/eINzWhNE4/o+4DDGlh8w";

        private const string Certificate =
            "MIIDGzCCAgOgAwIBAgIUX/CDGobO3MjcJdWmALb8+SXRClIwDQYJKoZIhvcNAQELBQAwHTEbMBkGA1UEAwwSSGVpbWRhbGwgZHVt"
            + "cCB0ZXN0MB4XDTI3MDEwMjE0NTAwMloXDTQ2MTIyODE0NTAwMlowHTEbMBkGA1UEAwwSSGVpbWRhbGwgZHVtcCB0ZXN0MIIBIjAN"
            + "BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsLGF2cBCxJzdHq1tgAoJ8GE0edOuOk7vMiTVsWOdWKrvKqb+8SX5DcAk68AngWKf"
            + "EGSM2a8Y4bqyf8rn68jAdhP9GvdebTYBl5FEDdFbn+/SCce6JAqDn9eZOTouRNkFr7TCc2vJr6zAA2AAj8Er/LPWeceE5wbTa4+Q"
            + "rfj3SsOmyfRdGVafZQU0YZyJ6ZQRkrX6UZA98ttEZrVPOsvAu/J1UGF8ePYjA7L5fRATaE3S79a08zAM486pv4tB7iUIAikHhBUo"
            + "Z7u6eMoJfpzUpnOcdXnemArcXFXtsnwQAxWbIP/9KmjPD1Mlf5HP//ooK0st1LKl/0yky1giaJQ7ywIDAQABo1MwUTAdBgNVHQ4E"
            + "FgQUHBHswbzxPnbe8bSa2V8evz0SPlswHwYDVR0jBBgwFoAUHBHswbzxPnbe8bSa2V8evz0SPlswDwYDVR0TAQH/BAUwAwEB/zAN"
            + "BgkqhkiG9w0BAQsFAAOCAQEAAzsTCi4nnbDRvtVX+/KSf9sIhsdxy+yS1PV+ANwWQJr4C813ZQlS7RVkpF8+0cFkpkRMM9wrheB2"
            + "k7ojAJOud7iL6UvZaNoLDHbtKX0Kj7se+XupbIfcpPgOmhXBpKAXHWVxRZe1t+RwlhtLGY2B4HA+3ReHauDKx2mbI6sB6hMeK+B1"
            + "3xgJLdxr9+IzaPlb7JvRvghQhSRjgwb05n75xb7+8iO8EAoRoBzrmBi9AmYahmidsbU36gvrOw/EtLCNFn6Ym5tQkDtx+cuZhBPV"
            + "2IIegvosxbNWzB9XQ6ojHz/XWVMA2XBAvkwrAU++GgYuavSF/2szrFi+m58q0NWfng==";

        [RequiresSystemFact(SystemFeature.FullDumpAndNoKeyInReleasedMemory)]
        public void AFullDump_AfterSignaturesAndRefusals_Should_NotHoldTheRsaKeyOfTheVault()
        {
            // Arrange
            var masked = Convert.FromBase64String(MaskedKey);
            using var vault = SecretVault.Create();
            using var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(Certificate));
            using var key = Unmasked(vault, masked);
            using var another = X509CertificateLoader.LoadCertificate(TestCertificates.Rsa.RawData);
            var options = new PdfSigningOptions { Certificate = certificate, PrivateKey = key };
            var refused = new PdfSigningOptions { Certificate = another, PrivateKey = key };
            var signer = new MicrosoftPdfSigner();
            var pdf = TestPdf.Create();
            using var memory = new BusyMemory();
            var path = ProcessDump.NewFile();

            try
            {
                // Act
                memory.Run(3, () =>
                {
                    Assert.True(new MicrosoftPdfSignatureValidator().Validate(signer.Sign(pdf, options), TestPdf.IntegrityOnly)[0].IsValid);
                    Assert.Throws<ArgumentException>(() => signer.Sign(pdf, refused));
                });

                ProcessDump.WriteFull(path);

                // Assert
                var parts = Parts(masked.Select(b => (byte)(b ^ Mask)).ToArray());
                var found = ProcessDump.Contains(path, parts.Select(part => part.Bytes).ToArray());

                Assert.True(found[0] || found[1], "the dump does not hold the public modulus: the search proves nothing");

                var left = parts.Where((_, i) => i > 1 && found[i]).Select(part => part.Name).ToArray();

                Assert.True(left.Length == 0, "the dump holds parts of the private key: " + string.Join(", ", left));
            }
            finally
            {
                File.Delete(path);
            }
        }

        // Each part in both byte orders, in two windows: memory that was used again can have lost one of them.
        internal static List<(string Name, byte[] Bytes)> Parts(ReadOnlySpan<byte> pkcs8)
        {
            using var rsa = RSA.Create();

            rsa.ImportPkcs8PrivateKey(pkcs8, out _);

            var all = rsa.ExportParameters(true);
            var result = new List<(string, byte[])> { ("modulus", all.Modulus[40..72]), ("modulus, reversed", Reversed(all.Modulus)[40..72]) };

            foreach (var (name, value) in new[] { ("D", all.D), ("P", all.P), ("Q", all.Q), ("DP", all.DP), ("DQ", all.DQ), ("InverseQ", all.InverseQ) })
            {
                foreach (var start in new[] { value.Length / 4, value.Length / 2 })
                {
                    result.Add(($"{name} at {start}", value[start..(start + 24)]));
                    result.Add(($"{name} at {start}, reversed", Reversed(value)[start..(start + 24)]));
                }
            }

            return result;
        }

        private static byte[] Reversed(byte[] value) => value.Reverse().ToArray();

        // the only readable copy of the key is in a buffer that is wiped before the signatures
        private static SealedSecret Unmasked(SecretVault vault, byte[] masked)
        {
            using var plain = SafeByteArray.Create(masked.Length);

            for (var i = 0; i < masked.Length; i++)
            {
                plain.Span[i] = (byte)(masked[i] ^ Mask);
            }

            return vault.Seal(plain.ReadOnlySpan);
        }
    }
}
