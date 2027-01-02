using System.Security.Cryptography;
using DevOnBike.Heimdall.Certificates;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Primitives;
using DevOnBike.Security.Tests.PdfSigning;

namespace DevOnBike.Security.Tests.Certificates
{
    /// <summary>
    /// PFX files of a sender who wants to stop the reader, or to get another answer from it. That sender knows the password, so
    /// the MAC of each file here is right: what stops the file is the check that the test is for.
    /// </summary>
    public sealed class PfxHostileInputTests
    {
        private static readonly byte[] Key = PdfSigningWithSecretTests.Pkcs8(TestCertificates.Ecdsa);
        private static readonly byte[] KeyBag = PfxWriter.PlainKey(Key);
        private static readonly byte[] CertificateBag = PfxWriter.Certificate(TestCertificates.Ecdsa.RawData);
        private static readonly byte[] Good = PfxWriter.Plain(CertificateBag, KeyBag);

        private static readonly Dictionary<string, (string Message, Func<byte[]> File)> Refused = new()
        {
            ["a file of 1 MiB and one byte"] = ("longer than 1048576 bytes", () => new byte[1024 * 1024 + 1]),
            ["no byte"] = ("damaged", () => []),
            ["another version"] = ("damaged", () => PfxWriter.File(PfxWriter.Sequence(Good), version: 4)),
            ["a MAC with 600,001 iterations"] = ("iteration count", () => PfxWriter.File(PfxWriter.Sequence(Good), statedIterations: 600_001)),
            ["a MAC with 2^40 iterations"] = ("iteration count", () => PfxWriter.File(PfxWriter.Sequence(Good), statedIterations: 1L << 40)),
            ["a MAC with no iteration"] = ("iteration count", () => PfxWriter.File(PfxWriter.Sequence(Good), statedIterations: 0)),
            ["a MAC with -1 iterations"] = ("iteration count", () => PfxWriter.File(PfxWriter.Sequence(Good), statedIterations: -1)),
            ["a MAC with a salt of 1025 bytes"] = ("salt", () => PfxWriter.File(PfxWriter.Sequence(Good), saltLength: 1025)),
            ["a part with 600,001 iterations"] = ("iteration count", () => WithPart(PfxWriter.Pbes2(600_001), new byte[16])),
            ["a part with no iteration"] = ("iteration count", () => WithPart(PfxWriter.Pbes2(0), new byte[16])),
            ["a part with a salt of 1025 bytes"] = ("salt", () => WithPart(PfxWriter.Pbes2(saltLength: 1025), new byte[16])),
            ["an older part with 600,001 iterations"] = ("iteration count", () => WithPart(PfxWriter.Older(PfxOids.TripleDesWithSha1, 600_001), new byte[16])),
            ["a key of another length than its cipher"] = ("damaged", () => WithPart(PfxWriter.Pbes2(keyLength: 16), new byte[16])),
            ["an initialization vector of 15 bytes"] = ("damaged", () => WithPart(PfxWriter.Pbes2(vectorLength: 15), new byte[16])),
            ["a part with no ciphertext"] = ("does not decrypt", () => WithPart(PfxWriter.Pbes2(), [])),
            ["a part that is not whole blocks"] = ("does not decrypt", () => WithPart(PfxWriter.Pbes2(), new byte[17])),
            ["an older part that is not whole blocks"] = ("does not decrypt", () => WithPart(PfxWriter.Older(PfxOids.TripleDesWithSha1), new byte[9])),
            ["a padding of 0"] = ("does not decrypt", () => WithPart(PfxWriter.Pbes2(), LastBytes(0))),
            ["a padding of 17"] = ("does not decrypt", () => WithPart(PfxWriter.Pbes2(), LastBytes(17))),
            ["a padding of 255"] = ("does not decrypt", () => WithPart(PfxWriter.Pbes2(), LastBytes(255))),
            ["a padding of different bytes"] = ("does not decrypt", () => WithPart(PfxWriter.Pbes2(), LastBytes(9, 3))),
            ["a key with a wrong padding"] = ("does not decrypt", () => File(CertificateBag, PfxWriter.ShroudedKey(PfxWriter.Pbes2(), LastBytes(9, 3)))),
            ["65 parts"] = ("64 parts", () => PfxWriter.File(PfxWriter.Sequence([Good, .. Enumerable.Repeat(PfxWriter.Plain(), 64)]))),
            ["201 certificates"] = ("200 certificates", () => File([KeyBag, .. Enumerable.Repeat(CertificateBag, 201)])),
            ["two keys"] = ("more than one private key", () => File(CertificateBag, KeyBag, KeyBag)),
            ["two keys, the second one encrypted"] = ("more than one private key", () => File(CertificateBag, KeyBag, PfxWriter.ShroudedKey(PfxWriter.Pbes2(), PfxWriter.EncryptPbes2(Key)))),
            ["a second key in nested contents"] = ("contents inside its contents", () => File(CertificateBag, KeyBag, PfxWriter.NestedContents(KeyBag))),
            ["no key"] = ("no private key", () => File(CertificateBag)),
            ["no part"] = ("no private key", () => PfxWriter.File(PfxWriter.Sequence())),
            ["no certificate"] = ("no certificate", () => File(KeyBag)),
            ["a certificate that is none"] = ("certificate in the PFX file could not be read", () => File(PfxWriter.Certificate([1, 2, 3]), KeyBag)),
            ["a key that is none"] = ("damaged", () => File(CertificateBag, PfxWriter.PlainKey(PfxWriter.Write(w => w.WriteInteger(0))))),
            ["an encrypted key that is none"] = ("damaged", () => File(CertificateBag, PfxWriter.ShroudedKey(PfxWriter.Pbes2(), PfxWriter.EncryptPbes2([1, 2, 3])))),
            ["a key with bytes after it"] = ("damaged", () => File(CertificateBag, PfxWriter.ShroudedKey(PfxWriter.Pbes2(), PfxWriter.EncryptPbes2([.. Key, 0])))),
            ["bytes that state 2 GB"] = ("damaged", () => [0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF, 2, 1, 3]),
            ["a part that states 2 GB"] = ("damaged", () => PfxWriter.File([0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF, 0x30, 0])),
            ["an octet string in 100,000 levels of an open length"] = ("damaged", () => PfxWriter.File(Nested(100_000, openLengths: true))),
            ["an octet string in 200,000 levels"] = ("damaged", () => PfxWriter.File(Nested(200_000, openLengths: false)))
        };

        public static TheoryData<string, string> RefusedFiles()
        {
            var rows = new TheoryData<string, string>();

            foreach (var name in Refused.Keys)
            {
                rows.Add("microsoft", name);
                rows.Add("bouncy castle", name);
            }

            return rows;
        }

        [Theory]
        [MemberData(nameof(RefusedFiles))]
        public void AHostileFile_Should_BeRefusedForItsDefect(string reader, string name)
        {
            // Arrange
            var (message, file) = Refused[name];
            var pfx = file();
            using var vault = SecretVault.Create();

            // Act
            var refused = Assert.Throws<InvalidPfxException>(() => PfxFixture.Reader(reader).Read(pfx, PfxReaderTests.Utf8(PfxWriter.Password), vault));

            // Assert
            Assert.Contains(message, refused.Message, StringComparison.Ordinal);
        }

        // control: the pieces of the table make a file that is read, so each row is refused for its defect alone
        [Theory]
        [InlineData("microsoft")]
        [InlineData("bouncy castle")]
        public void TheSamePieces_WithoutADefect_Should_BeRead(string reader)
        {
            using var vault = SecretVault.Create();

            byte[][] files =
            [
                PfxWriter.File(PfxWriter.Sequence(Good)),
                PfxWriter.File(PfxWriter.Sequence(Good), saltLength: 1024),
                PfxWriter.File(PfxWriter.Sequence([Good, .. Enumerable.Repeat(PfxWriter.Plain(), 63)])),
                File([KeyBag, .. Enumerable.Repeat(CertificateBag, 200)]),
                File(CertificateBag, PfxWriter.ShroudedKey(PfxWriter.Pbes2(keyLength: 32), PfxWriter.EncryptPbes2(Key))),
                WithPart(PfxWriter.Pbes2(), PfxWriter.EncryptPbes2(PfxWriter.Sequence()))
            ];

            foreach (var file in files)
            {
                using var contents = PfxFixture.Reader(reader).Read(file, PfxReaderTests.Utf8(PfxWriter.Password), vault);

                Assert.Equal(TestCertificates.Ecdsa.RawData, contents.Certificate.RawData);
            }
        }

        // the reader of .NET takes an identifier of 64 numbers with 128 bits each, and the message of the exception goes to a log
        [Theory]
        [InlineData("microsoft")]
        [InlineData("bouncy castle")]
        public void AnIdentifierOfAnyLength_Should_GiveAShortMessage(string reader)
        {
            var identifier = "1.2" + string.Concat(Enumerable.Repeat(".3", 20));
            var longOne = "1.2" + string.Concat(Enumerable.Repeat(".1329227995784915872903807060280344575", 60));
            using var vault = SecretVault.Create();

            Func<string, byte[]>[] places =
            [
                oid => PfxWriter.File(PfxWriter.Sequence(Good), contentType: oid),
                oid => PfxWriter.File(PfxWriter.Sequence(PfxWriter.Encrypted(PfxWriter.Pbes2(), new byte[16], oid))),
                oid => WithPart(PfxWriter.Older(oid), new byte[16]),
                oid => WithPart(PfxWriter.Pbes2(hash: oid), new byte[16])
            ];

            foreach (var place in places)
            {
                Assert.Contains(identifier, Refuse(place(identifier)), StringComparison.Ordinal);
                Assert.InRange(Refuse(place(longOne)).Length, 1, 450);
            }

            string Refuse(byte[] pfx) => Assert.Throws<UnsupportedAlgorithmException>(() => PfxFixture.Reader(reader).Read(pfx, PfxReaderTests.Utf8(PfxWriter.Password), vault)).Message;
        }

        // one count is small enough, and the file has many of them
        [Theory]
        [InlineData("microsoft")]
        [InlineData("bouncy castle")]
        public void ManyParts_Should_NotAddUpToUnlimitedWork(string reader)
        {
            // Arrange: each part costs 200,000 rounds; ten of them are the limit
            const int iterations = 200_000;
            var part = PfxWriter.Encrypted(PfxWriter.Pbes2(iterations), PfxWriter.EncryptPbes2(PfxWriter.Sequence(), iterations));
            using var vault = SecretVault.Create();

            // Act
            var refused = Assert.Throws<InvalidPfxException>(() => PfxFixture.Reader(reader).Read(
                PfxWriter.File(PfxWriter.Sequence([.. Enumerable.Repeat(part, 63), Good])), PfxReaderTests.Utf8(PfxWriter.Password), vault));

            // Assert
            Assert.Contains("together", refused.Message, StringComparison.Ordinal);
        }

        // an older part derives a key of two hash blocks and a vector of one: three times its iterations
        [Theory]
        [InlineData("microsoft")]
        [InlineData("bouncy castle")]
        public void TheBudget_Should_CountTheVectorOfAnOlderPart(string reader)
        {
            // Arrange: 3 parts are 1,800,000 rounds and pass; 4 parts are 2,400,000, and 1,600,000 without the vectors
            const int iterations = 200_000;
            var part = PfxWriter.Encrypted(PfxWriter.Older(PfxOids.TripleDesWithSha1, iterations), PfxWriter.EncryptOlder(PfxWriter.Sequence(), iterations));
            using var vault = SecretVault.Create();

            // Act
            using var three = Read(3);
            var refused = Assert.Throws<InvalidPfxException>(() => Read(4));

            // Assert
            Assert.Equal(TestCertificates.Ecdsa.RawData, three.Certificate.RawData);
            Assert.Contains("together", refused.Message, StringComparison.Ordinal);

            PfxContents Read(int parts) => PfxFixture.Reader(reader).Read(
                PfxWriter.File(PfxWriter.Sequence([.. Enumerable.Repeat(part, parts), Good])), PfxReaderTests.Utf8(PfxWriter.Password), vault);
        }

        // a longer key costs all iterations for each block of the hash
        [Fact]
        public void TheBudget_Should_CountEachBlockOfAKey()
        {
            var budget = new PfxWorkBudget();

            for (var i = 0; i < 3; i++)
            {
                budget.Derive(300_000, 32, 20); // two blocks each
            }

            budget.Derive(200_000, 20, 20);

            Assert.Throws<InvalidPfxException>(() => budget.Derive(1, 1, 20));
        }

        [Theory]
        [InlineData("microsoft")]
        [InlineData("bouncy castle")]
        public void AFileThatIsCut_Should_BeRefused_AtEachLength(string reader)
        {
            var pfx = PfxWriter.File(PfxWriter.Sequence(Good));
            var password = PfxReaderTests.Utf8(PfxWriter.Password);
            var target = PfxFixture.Reader(reader);
            using var vault = SecretVault.Create();

            for (var length = 0; length < pfx.Length; length++)
            {
                Assert.Throws<InvalidPfxException>(() => target.Read(pfx[..length], password, vault));
            }
        }

        // damage before the MAC, and damage of a sender who makes the MAC after it
        [Theory]
        [InlineData("microsoft", false)]
        [InlineData("microsoft", true)]
        [InlineData("bouncy castle", false)]
        [InlineData("bouncy castle", true)]
        public void RandomDamage_Should_GiveAnAnswerOrADocumentedException(string reader, bool macAfterTheDamage)
        {
            // Arrange
            var random = new Random(12);
            var password = PfxReaderTests.Utf8(PfxWriter.Password);
            var target = PfxFixture.Reader(reader);
            var safe = PfxWriter.Sequence(
                PfxWriter.Encrypted(PfxWriter.Pbes2(), PfxWriter.EncryptPbes2(PfxWriter.Sequence(CertificateBag))),
                PfxWriter.Plain(PfxWriter.ShroudedKey(PfxWriter.Pbes2(), PfxWriter.EncryptPbes2(Key), [1])),
                PfxWriter.Plain(CertificateBag));
            var whole = PfxWriter.File(safe);
            using var vault = SecretVault.Create();
            var read = 0;
            var refused = 0;

            // Act
            for (var round = 0; round < 1500; round++)
            {
                var bytes = (macAfterTheDamage ? safe : whole).ToArray();

                for (var i = random.Next(1, 5); i > 0; i--)
                {
                    bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
                }

                try
                {
                    target.Read(macAfterTheDamage ? PfxWriter.File(bytes) : bytes, password, vault).Dispose();
                    read++;
                }
                catch (Exception e) when (e is InvalidPfxException or UnsupportedAlgorithmException)
                {
                    refused++;
                }
            }

            // Assert: damage inside a certificate can leave a file that is read, when its sender makes the MAC after it
            Assert.Equal(1500, read + refused);
            Assert.True(refused > 300, $"{refused} files were refused");

            if (macAfterTheDamage)
            {
                Assert.True(read > 0, "no damaged file was read: the damage never reached the parts behind the MAC");
            }
        }

        private static byte[] File(params byte[][] bags) => PfxWriter.File(PfxWriter.Sequence(PfxWriter.Plain(bags)));

        private static byte[] WithPart(byte[] algorithm, byte[] ciphertext) => PfxWriter.File(PfxWriter.Sequence(PfxWriter.Encrypted(algorithm, ciphertext), Good));

        /// <summary>Two encrypted blocks whose last bytes are these, without a padding of their own.</summary>
        private static byte[] LastBytes(params byte[] last)
        {
            var plaintext = new byte[32];

            last.CopyTo(plaintext, plaintext.Length - last.Length);

            return PfxWriter.EncryptPbes2(plaintext, padding: PaddingMode.None);
        }

        /// <summary>AuthenticatedSafe with one part, whose octet string is in pieces, and each piece in pieces again.</summary>
        private static byte[] Nested(int levels, bool openLengths)
        {
            byte[] type = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];

            if (openLengths)
            {
                byte[] open = [0x30, 0x80, 0x30, 0x80, .. type, 0xA0, 0x80, .. Enumerable.Repeat<byte[]>([0x24, 0x80], levels).SelectMany(x => x)];

                return [.. open, .. new byte[2 * levels + 6]];
            }

            // each level has a header of five bytes
            var strings = new byte[5 * levels];

            for (var i = 0; i < levels; i++)
            {
                var length = strings.Length - 5 * (i + 1);

                new byte[] { 0x24, 0x83, (byte)(length >> 16), (byte)(length >> 8), (byte)length }.CopyTo(strings, 5 * i);
            }

            return Header(0x30, [.. Header(0x30, [.. type, .. Header(0xA0, strings)])]);
        }

        private static byte[] Header(byte tag, byte[] content) => [tag, 0x83, (byte)(content.Length >> 16), (byte)(content.Length >> 8), (byte)content.Length, .. content];
    }
}
