using DevOnBike.Heimdall.FormatPreservingEncryption;
using Microsoft.AspNetCore.DataProtection;
using Org.BouncyCastle.Utilities.Encoders;
using System.Text;

namespace DevOnBike.Security.Tests.FormatPreservingEncryption
{
    public class FpeTests
    {
        [Fact]
        public void CreditCardFpe_EncryptionDecryption()
        {
            var key = Hex.Decode("EF4359D8D580AA4F7F036D6F04FC6A942B7E151628AED2A6");

            // A tweak is public, non-secret data that changes the encryption output.
            // For example, you could use a customer ID or a portion of the card's BIN.
            var tweak = Encoding.UTF8.GetBytes("some-public-tweak-data");

            var secretKey = new Secret(key);
            var secretTweak = new Secret(tweak);
            var fpe = new CreditCardFpe(secretKey, secretTweak);

            // 3. Define the credit card number to encrypt
            var originalCardNumber = "4242424242424242";

            // 4. Encrypt the number
            var encryptedCardNumber = fpe.Encrypt(originalCardNumber);

            // 5. Decrypt the number
            var decryptedCardNumber = fpe.Decrypt(encryptedCardNumber);

            Assert.Equal(originalCardNumber, decryptedCardNumber);
        }
        
        [Fact]
        public void EmailFpe_EncryptionDecryption()
        {
            var key = Hex.Decode("EF4359D8D580AA4F7F036D6F04FC6A942B7E151628AED2A6");

            // A tweak is public, non-secret data that changes the encryption output.
            // For example, you could use a customer ID or a portion of the card's BIN.
            var secretKey = new Secret(key);
            var fpe = new EmailFpe(secretKey);

            // 3. Define the credit card number to encrypt
            var originalEmail = "somfink@gmail.com";

            // 4. Encrypt the number
            var encryptedEmail = fpe.Encrypt(originalEmail);

            // 5. Decrypt the number
            var decryptedEmail = fpe.Decrypt(encryptedEmail);

            Assert.Equal(originalEmail, decryptedEmail);
        }

        /// <summary>
        /// NIST SP 800-38G FF1-AES128 known-answer samples (radix 10).
        /// Sample #1: empty tweak. Sample #2: tweak 39..30.
        /// </summary>
        [Theory]
        [InlineData("", "2433477484")]
        [InlineData("39383736353433323130", "6124200773")]
        public void CreditCardFpe_Should_MatchNistFf1KnownAnswerVectors(string tweakHex, string expected)
        {
            var key = Hex.Decode("2B7E151628AED2A6ABF7158809CF4F3C");
            var tweak = tweakHex.Length == 0 ? [] : Hex.Decode(tweakHex);

            using var secretKey = new Secret(key);
            using var secretTweak = new Secret(tweak);

            var fpe = new CreditCardFpe(secretKey, secretTweak);

            var encrypted = fpe.Encrypt("0123456789");

            Assert.Equal(expected, encrypted);
            Assert.Equal("0123456789", fpe.Decrypt(encrypted));
        }

        /// <summary>
        /// NIST SP 800-38G: the FF1 domain must hold at least 1,000,000 values,
        /// so for radix 10 inputs shorter than 6 digits must be rejected.
        /// </summary>
        [Theory]
        [InlineData("12345")]
        [InlineData("1")]
        [InlineData("")]
        public void CreditCardFpe_Should_RejectInputsBelowMinimumDomainSize(string tooShort)
        {
            var key = Hex.Decode("2B7E151628AED2A6ABF7158809CF4F3C");

            using var secretKey = new Secret(key);
            using var secretTweak = new Secret("tweak"u8.ToArray());

            var fpe = new CreditCardFpe(secretKey, secretTweak);

            Assert.Throws<ArgumentException>(() => fpe.Encrypt(tooShort));
            Assert.Throws<ArgumentException>(() => fpe.Decrypt(tooShort));
        }

        [Fact]
        public void CreditCardFpe_Should_AcceptExactlySixDigits()
        {
            var key = Hex.Decode("2B7E151628AED2A6ABF7158809CF4F3C");

            using var secretKey = new Secret(key);
            using var secretTweak = new Secret("tweak"u8.ToArray());

            var fpe = new CreditCardFpe(secretKey, secretTweak);

            var encrypted = fpe.Encrypt("123456");

            Assert.Equal(6, encrypted.Length);
            Assert.Equal("123456", fpe.Decrypt(encrypted));
        }

        // The work of FF1 grows faster than the square of the length: 4000 digits took several seconds of one processor.
        [Fact]
        public void CreditCardFpe_Should_BoundTheLength()
        {
            var key = Hex.Decode("2B7E151628AED2A6ABF7158809CF4F3C");

            using var secretKey = new Secret(key);
            using var secretTweak = new Secret("tweak"u8.ToArray());

            var fpe = new CreditCardFpe(secretKey, secretTweak);
            var longest = string.Concat(Enumerable.Range(0, AbstractFormatPreservingEncryption.DefaultMaxLength).Select(i => (char)('0' + i * 7 % 10)));

            Assert.Equal(256, longest.Length);
            Assert.Equal(longest, fpe.Decrypt(fpe.Encrypt(longest)));

            var tooLong = longest + "7";
            var onEncrypt = Assert.Throws<ArgumentException>(() => fpe.Encrypt(tooLong));

            Assert.DoesNotContain(tooLong[..16], onEncrypt.Message);   // the text is the secret: never in a message
            Assert.Throws<ArgumentException>(() => fpe.Decrypt(tooLong));

            var stopwatch = System.Diagnostics.Stopwatch.StartNew();

            Assert.Throws<ArgumentException>(() => fpe.Encrypt(new string('1', 4000)));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(1), $"refusing 4000 digits took {stopwatch.Elapsed}");
        }
    }
}