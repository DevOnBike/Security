using System.Security.Cryptography;
using DevOnBike.Heimdall.Hashing;
using DevOnBike.Heimdall.Randomization;
using Microsoft.Extensions.Options;

namespace DevOnBike.Security.Tests.Hashing
{
    public sealed class Pbkdf2PasswordHasherTests
    {
        private const string TestPassword = "MySecurePassword_123!";               

        [Fact]
        public void HashPassword_Then_VerifyPassword_Should_Succeed()
        {
            // Arrange
            var hasher = CreateHasher();

            // Act
            var hashedPassword = hasher.Hash(TestPassword);
            var isPasswordCorrect = hasher.Verify(TestPassword, hashedPassword);

            // Assert
            Assert.True(isPasswordCorrect);
            Assert.NotNull(hashedPassword);
            Assert.NotEmpty(hashedPassword);
        }

        
        [Fact]
        public void VerifyPassword_With_IncorrectPassword_Should_Fail()
        {
            // Arrange
            var hasher = CreateHasher();
            var hashedPassword = hasher.Hash(TestPassword);

            // Act
            var isPasswordCorrect = hasher.Verify("ThisIsTheWrongPassword", hashedPassword);

            // Assert
            Assert.False(isPasswordCorrect);
        }

        [Theory]
        [InlineData("not;enough;parts")]
        [InlineData("not_an_int;c2FsdA==;aGFzaA==")] // Invalid iteration count
        [InlineData("1000;invalid-base64;aGFzaA==")] // Invalid salt
        [InlineData("1000;c2FsdA==;invalid-base64")] // Invalid hash
        [InlineData(null)]
        [InlineData("")]
        [InlineData(";;")]
        public void VerifyPassword_With_InvalidHashFormat_Should_Fail(string invalidHash)
        {
            // Arrange
            var hasher = CreateHasher();

            // Act
            var result = hasher.Verify(TestPassword, invalidHash);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void HashedPassword_Should_BeDifferent_ForSamePassword_DueToRandomSalt()
        {
            // Arrange
            var hasher = CreateHasher();

            // Act
            var hash1 = hasher.Hash(TestPassword);
            var hash2 = hasher.Hash(TestPassword);

            // Assert
            Assert.NotEqual(hash1, hash2);
        }

        [Fact]
        public void VerifyPassword_Should_Succeed_EvenIfHasherHasDifferentDefaultIterations()
        {
            // Arrange
            // Create a hash using a low iteration count (e.g., old password)
            var oldHasher = CreateHasher(1000); // Old hasher with 1000 iterations
            var oldHashedPassword = oldHasher.Hash(TestPassword);

            // Now, simulate the application being updated to use a higher iteration count
            var newHasher = CreateHasher(5000);

            // Act
            // The new hasher should still be able to verify the old password because
            // the iteration count is stored inside the hash string itself.
            var isPasswordCorrect = newHasher.Verify(TestPassword, oldHashedPassword);

            // Assert
            Assert.True(isPasswordCorrect);
        }

        [Fact]
        public void Verify_Should_Reject_IterationCount_BelowConfiguredMinimum()
        {
            // Arrange: a stored hash claiming a trivially low work factor
            // (simulates a tampered record enabling a downgrade attack).
            var hasher = CreateHasher();
            var salt = Convert.ToBase64String(new byte[32]);
            var hash = Convert.ToBase64String(new byte[32]);
            var tamperedHash = $"1;{salt};{hash}";

            // Act
            var result = hasher.Verify(TestPassword, tamperedHash);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void Verify_Should_Reject_IterationCount_AboveConfiguredMaximum()
        {
            // Arrange: a stored hash claiming an absurd work factor
            // (simulates a denial-of-service attempt via a crafted record).
            var hasher = CreateHasher();
            var salt = Convert.ToBase64String(new byte[32]);
            var hash = Convert.ToBase64String(new byte[32]);
            var dosHash = $"{int.MaxValue};{salt};{hash}";

            // Act
            var result = hasher.Verify(TestPassword, dosHash);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void Verify_Should_Reject_DegenerateSaltOrHashLengths()
        {
            // Arrange: structurally valid record with empty salt and hash.
            var hasher = CreateHasher();
            var degenerate = $"1000;{Convert.ToBase64String([])};{Convert.ToBase64String([])}";

            // Act
            var result = hasher.Verify(TestPassword, degenerate);

            // Assert
            Assert.False(result);
        }

        [Fact]
        public void Hash_Should_ProduceStandardPhcFormat()
        {
            var hasher = CreateHasher(1000);

            var hashedPassword = hasher.Hash(TestPassword);

            // $pbkdf2-sha256$i=1000$<salt>$<hash>, Base64 without padding
            Assert.StartsWith("$pbkdf2-sha256$i=1000$", hashedPassword);
            Assert.Equal(5, hashedPassword.Split('$').Length);
            Assert.DoesNotContain("=", hashedPassword.Split('$')[3]);
            Assert.DoesNotContain("=", hashedPassword.Split('$')[4]);
        }

        [Fact]
        public void Verify_Should_Accept_LegacyPrePhcRecords()
        {
            // A record in the old ITERATIONS;SALT;HASH format, as produced by
            // earlier versions of this hasher — must keep verifying.
            var hasher = CreateHasher(1000);
            var salt = RandomNumberGenerator.GetBytes(32);
            var hash = Rfc2898DeriveBytes.Pbkdf2(TestPassword, salt, 1000, HashAlgorithmName.SHA256, 32);
            var legacyRecord = $"1000;{Convert.ToBase64String(salt)};{Convert.ToBase64String(hash)}";

            Assert.True(hasher.Verify(TestPassword, legacyRecord));
            Assert.False(hasher.Verify("WrongPassword", legacyRecord));
        }

        [Fact]
        public void Verify_Should_Reject_PhcRecordWithDifferentAlgorithmId()
        {
            var hasher = CreateHasher(1000);
            var hashedPassword = hasher.Hash(TestPassword);

            var foreignRecord = hashedPassword.Replace("$pbkdf2-sha256$", "$pbkdf2-sha512$");

            Assert.False(hasher.Verify(TestPassword, foreignRecord));
        }

        [Fact]
        public void Verify_Should_Reject_PhcRecordWithDowngradedIterations()
        {
            var hasher = CreateHasher(1000);
            var hashedPassword = hasher.Hash(TestPassword);

            var downgraded = hashedPassword.Replace("$i=1000$", "$i=1$");

            Assert.False(hasher.Verify(TestPassword, downgraded));
        }

        [Fact]
        public void DefaultOptions_Should_MeetOwaspRecommendations()
        {
            Assert.True(PasswordHasherOptions.Default.Iterations >= 600_000,
                "Default PBKDF2 iteration count must meet the OWASP recommendation (>= 600 000 for HMAC-SHA256).");
            Assert.True(PasswordHasherOptions.Default.SaltSize >= 16);
            Assert.True(PasswordHasherOptions.Default.HashSize >= 32);
        }

        private IOptions<PasswordHasherOptions> CreateOptions(int iterationCount = 1000) // Use low iteration for fast tests
        {
            var options = new PasswordHasherOptions { Iterations = iterationCount };

            return Options.Create(options);
        }

        private Pbkdf2PasswordHasher CreateHasher(int iterationCount = 1000)
        {
            return new Pbkdf2PasswordHasher(CreateOptions(iterationCount), HashAlgorithmName.SHA256, new DefaultRandom());
        }
    }
}
