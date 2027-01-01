using DevOnBike.Heimdall.FormatPreservingEncryption;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Utilities.Encoders;

namespace DevOnBike.Security.Tests.FormatPreservingEncryption
{
    public sealed class EmailFpeTests
    {
        private static readonly byte[] Key = Hex.Decode("EF4359D8D580AA4F7F036D6F04FC6A942B7E151628AED2A6");

        private static EmailFpe Create(bool normalizeHostCase = false) => new(new Secret(Key), normalizeHostCase);

        /// <summary>
        /// Outputs of the implementation before the parser was replaced (it used System.Net.Mail.MailAddress):
        /// data already stored must stay decryptable and new encryptions must not change.
        /// </summary>
        [Theory]
        [InlineData("somfink@gmail.com", "GqTC93Q@gmail.com")]
        [InlineData("John.Smith_99@Example.COM", "n.62Z6kLiOvUD@Example.COM")]
        [InlineData("a-b.c_d@sub.example.org", "u3ZZ45B@sub.example.org")]
        [InlineData("abcd@x.io", "7pY3@x.io")]
        public void Encrypt_Should_KeepProducingTheSameCiphertexts(string plain, string expected)
        {
            var fpe = Create();

            Assert.Equal(expected, fpe.Encrypt(plain));
            Assert.Equal(plain, fpe.Decrypt(expected));
        }

        [Fact]
        public void Decrypt_Should_AcceptEveryCiphertextTheCipherCanProduce()
        {
            // A ciphertext may start or end with a dot or contain "..": RFC 5322 parsers (MailAddress) refuse such an address,
            // so with the old parser the value could be encrypted but never decrypted.
            var fpe = Create();
            var alphabet = EmailLocalPartAlphabetCharacters;
            var random = new Random(7);
            var awkward = 0;

            for (var i = 0; i < 4000; i++)
            {
                var local = new string(Enumerable.Range(0, random.Next(4, 20)).Select(_ => alphabet[random.Next(alphabet.Length)]).ToArray());
                var address = $"{local}@example.com";
                var encrypted = fpe.Encrypt(address);

                var cipherLocal = encrypted[..encrypted.LastIndexOf('@')];

                if (cipherLocal.StartsWith('.') || cipherLocal.EndsWith('.') || cipherLocal.Contains("..", StringComparison.Ordinal))
                {
                    awkward++;
                }

                Assert.Equal(address, fpe.Decrypt(encrypted));
            }

            Assert.True(awkward > 50, $"only {awkward} awkward ciphertexts were exercised");
        }

        [Theory]
        [InlineData(".abc.@x.com")]
        [InlineData("..abc@x.com")]
        [InlineData("a..b..c@x.com")]
        [InlineData("-_-_@x.com")]
        public void Encrypt_Should_AcceptDotsWhereverTheyAre(string address)
        {
            var fpe = Create();

            Assert.Equal(address, fpe.Decrypt(fpe.Encrypt(address)));
        }

        [Theory]
        [InlineData("Some One <someone@x.com>")]  // the old parser silently dropped the display name
        [InlineData("\"quoted\"@x.com")]
        [InlineData("plus+tag@x.com")]
        [InlineData("with space@x.com")]
        [InlineData("a@b@c.com")]
        [InlineData("abc@")]
        [InlineData("@x.com")]
        [InlineData("no-at-sign")]
        [InlineData("abc")]                           // shorter than the FF1 domain floor (4)
        [InlineData("abc@x.com")]
        [InlineData("abcd@ x.com")]
        [InlineData("abcd@x<.com")]
        [InlineData("zażółć@x.com")]
        public void Encrypt_Should_RejectInsteadOfAltering(string address)
        {
            var fpe = Create();

            var error = Assert.Throws<ArgumentException>(() => fpe.Encrypt(address));

            Assert.DoesNotContain(address.Trim(), error.Message); // personal data must not end up in logs through exception messages
            Assert.Throws<ArgumentException>(() => fpe.Decrypt(address));
        }

        [Fact]
        public void Encrypt_Should_BoundTheLengths()
        {
            var fpe = Create();

            // no RFC limit (the old parser had none either, so such values may already be stored), only a bound on the work:
            // 256 characters before the '@' (FF1 runs over them, and its work grows faster than the square of the length),
            // 1024 after it (the host is only the tweak)
            var longLocal = new string('a', 200) + "@x.com";
            var longestLocal = new string('a', 256) + "@x.com";
            var longestHost = "abcd@" + new string('x', 1024);

            Assert.Equal(longLocal, fpe.Decrypt(fpe.Encrypt(longLocal)));
            Assert.Equal(longestLocal, fpe.Decrypt(fpe.Encrypt(longestLocal)));
            Assert.Equal(longestHost, fpe.Decrypt(fpe.Encrypt(longestHost)));
            // refused by this class, with its own parameter name, before the base class sees the local part
            Assert.Equal("address", Assert.Throws<ArgumentException>(() => fpe.Encrypt(new string('a', 257) + "@x.com")).ParamName);
            Assert.Equal("address", Assert.Throws<ArgumentException>(() => fpe.Decrypt(new string('a', 257) + "@x.com")).ParamName);
            Assert.Throws<ArgumentException>(() => fpe.Encrypt(new string('a', 1025) + "@x.com"));
            Assert.Throws<ArgumentException>(() => fpe.Encrypt("abcd@" + new string('x', 1025)));

            // the way out for a longer value that is already stored: a subclass that raises the bound
            var lenient = new LongLocalPartEmailFpe(new Secret(Key));
            var stored = new string('a', 300) + "@x.com";

            Assert.Equal(stored, lenient.Decrypt(lenient.Encrypt(stored)));
            Assert.Throws<ArgumentException>(() => lenient.Encrypt(new string('a', 401) + "@x.com"));
        }

        private sealed class LongLocalPartEmailFpe(Secret key) : EmailFpe(key)
        {
            protected override int MaxLength => 400;
        }

        [Theory]
        [InlineData(" somfink@gmail.com")]
        [InlineData("somfink@gmail.com ")]
        [InlineData("\tsomfink@gmail.com\r\n")]
        public void Surrounding_Whitespace_Should_BeTrimmed_AsTheOldParserDid(string padded)
        {
            var fpe = Create();

            Assert.Equal("GqTC93Q@gmail.com", fpe.Encrypt(padded));
            Assert.Equal("somfink@gmail.com", fpe.Decrypt(" GqTC93Q@gmail.com\n"));
        }

        [Fact]
        public void EmptyAndNull_Should_PassThrough()
        {
            var fpe = Create();

            Assert.Null(fpe.Encrypt(null));
            Assert.Equal(string.Empty, fpe.Decrypt(string.Empty));
        }

        [Fact]
        public void Host_Should_ActAsTweak()
        {
            var fpe = Create();

            Assert.NotEqual(fpe.Encrypt("abcdef@one.com")[..6], fpe.Encrypt("abcdef@two.com")[..6]);
        }

        [Fact]
        public void HostCase_Should_MatterByDefault_AndNotWhenNormalized()
        {
            var original = Create();
            var normalizing = Create(normalizeHostCase: true);

            // default: the host is the tweak byte for byte, so a host whose case was changed cannot be decrypted
            var encrypted = original.Encrypt("abcdef@Example.COM");

            Assert.NotEqual(encrypted, original.Encrypt("abcdef@example.com"));
            Assert.NotEqual("abcdef@example.com", original.Decrypt(encrypted.Replace("Example.COM", "example.com")));

            // opt-in: the case of the host does not change the ciphertext, and the host itself is returned as given
            var normalized = normalizing.Encrypt("abcdef@Example.COM");

            Assert.Equal(normalizing.Encrypt("abcdef@example.com")[..6], normalized[..6]);
            Assert.EndsWith("@Example.COM", normalized);
            Assert.Equal("abcdef@example.com", normalizing.Decrypt(normalized.Replace("Example.COM", "example.com")));
            Assert.Equal("abcdef@Example.COM", normalizing.Decrypt(normalized));

            // for an all-lower-case host both modes agree (existing data stays valid)
            Assert.Equal(original.Encrypt("abcdef@example.com"), normalizing.Encrypt("abcdef@example.com"));
        }

        [Fact]
        public void Decrypt_Should_NotAuthenticate()
        {
            // documents the property: any string over the alphabet "decrypts"; FF1 is no integrity check
            var fpe = Create();

            Assert.NotEmpty(fpe.Decrypt("abcdefgh@example.com"));
        }

        private const string EmailLocalPartAlphabetCharacters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_";
    }
}
