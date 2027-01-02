using System.Security.Cryptography;
using DevOnBike.Heimdall.Certificates;
using DevOnBike.Heimdall.Certificates.Abstractions;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Security.Tests.PdfSigning;

namespace DevOnBike.Security.Tests.Certificates
{
    /// <summary>
    /// The purpose of <see cref="IPfxReader"/>, asked of another process that writes a full dump of this one: after both readers
    /// read a file and also refused it, the dump holds the public part of its RSA key and no private part. It needs no setting
    /// of glibc, because the reader gives the private key to no library: OpenSSL decrypts it into a buffer of this library.
    /// </summary>
    /// <remarks>
    /// The file is used by this test only, and the searched parts are computed after the dump, so nothing else leaves the key
    /// in the process. The libraries keep keys that they derived from the password: the test does not search them.
    /// </remarks>
    [Collection(TimingSensitiveCollection.Name)]
    public sealed class PfxKeyDumpTests
    {
        [RequiresSystemFact(SystemFeature.FullDump)]
        public void AFullDump_AfterAPfxFileWasRead_Should_NotHoldItsPrivateKey()
        {
            // Arrange
            var fixture = PfxFixtures.Get(PfxFixtures.ForTheDump);
            var pfx = fixture.Bytes;
            IPfxReader[] readers = [new MicrosoftPfxReader(), new BouncyCastlePfxReader()];
            using var vault = SecretVault.Create();
            using var memory = new BusyMemory();
            var path = ProcessDump.NewFile();
            PfxContents contents = null;

            try
            {
                // Act
                memory.Run(3, () =>
                {
                    foreach (var reader in readers)
                    {
                        contents?.Dispose();
                        contents = reader.Read(pfx, fixture.Secret, vault);

                        Assert.Throws<InvalidPfxException>(() => reader.Read(pfx, PfxReaderTests.Utf8("another"), vault));
                    }
                });

                ProcessDump.WriteFull(path);

                // Assert
                using var open = contents.PrivateKey.Open();

                Assert.Equal(fixture.KeyHash, Convert.ToHexStringLower(SHA256.HashData(open.Span)));

                var parts = PdfSigningKeyDumpTests.Parts(open.Span);
                var found = ProcessDump.Contains(path, parts.Select(part => part.Bytes).ToArray());

                Assert.True(found[0] || found[1], "the dump does not hold the public modulus: the search proves nothing");

                var left = parts.Where((_, i) => i > 1 && found[i]).Select(part => part.Name).ToArray();

                Assert.True(left.Length == 0, "the dump holds parts of the private key: " + string.Join(", ", left));
            }
            finally
            {
                contents?.Dispose();
                File.Delete(path);
            }
        }
    }
}
