using DevOnBike.Heimdall.Hashing;
using DevOnBike.Heimdall.Randomization;
using Microsoft.Extensions.Options;

namespace DevOnBike.Security.Tests.Hashing
{
    public sealed class Argon2idPasswordHasherTests
    {
        private const string TestPassword = "CorrectHorseBatteryStaple_77!";

        [Fact]
        public void HashThenVerify_Should_Succeed()
        {
            var hasher = CreateHasher();

            var stored = hasher.Hash(TestPassword);

            Assert.True(hasher.Verify(TestPassword, stored));
        }

        [Fact]
        public void Hash_Should_ProducePhcFormat()
        {
            var hasher = CreateHasher();

            var stored = hasher.Hash(TestPassword);

            Assert.StartsWith("$argon2id$v=19$m=", stored);
            Assert.Equal(5, stored.Split('$', StringSplitOptions.RemoveEmptyEntries).Length);
        }

        [Fact]
        public void Verify_Should_Fail_ForWrongPassword()
        {
            var hasher = CreateHasher();
            var stored = hasher.Hash(TestPassword);

            Assert.False(hasher.Verify("WrongPassword", stored));
        }

        [Fact]
        public void Hashes_Should_Differ_ForSamePassword()
        {
            var hasher = CreateHasher();

            Assert.NotEqual(hasher.Hash(TestPassword), hasher.Hash(TestPassword));
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("$argon2i$v=19$m=8192,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g")] // argon2i, not argon2id
        [InlineData("$argon2id$v=16$m=8192,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g")] // old version
        [InlineData("$argon2id$v=19$m=8192,t=2$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g")] // missing p
        [InlineData("not-a-phc-string")]
        public void Verify_Should_Fail_ForInvalidFormat(string invalid)
        {
            var hasher = CreateHasher();

            Assert.False(hasher.Verify(TestPassword, invalid));
        }

        [Fact]
        public void Verify_Should_Reject_MemoryBelowMinimum()
        {
            // Downgrade attack: tampered record demands only 1 KiB of memory.
            var hasher = CreateHasher();
            var stored = hasher.Hash(TestPassword).Replace("m=8192", "m=1");

            Assert.False(hasher.Verify(TestPassword, stored));
        }

        [Fact]
        public void Verify_Should_Reject_MemoryAboveMaximum()
        {
            // Denial of service: tampered record demands 64 GiB of memory.
            var hasher = CreateHasher();
            var stored = hasher.Hash(TestPassword).Replace("m=8192", "m=67108864");

            Assert.False(hasher.Verify(TestPassword, stored));
        }

        [Fact]
        public void Verify_Should_Accept_ParametersDifferentFromCurrentDefaults()
        {
            // A legacy hash with weaker-but-allowed parameters must still verify,
            // because the parameters are stored in the hash itself.
            var oldHasher = CreateHasher(memoryKb: 8_192, iterations: 1);
            var stored = oldHasher.Hash(TestPassword);

            var newHasher = CreateHasher(memoryKb: 19_456, iterations: 2);

            Assert.True(newHasher.Verify(TestPassword, stored));
        }

        [Fact]
        public void DefaultOptions_Should_MeetOwaspRecommendations()
        {
            Assert.True(Argon2PasswordHasherOptions.Default.MemoryKb >= 19_456);
            Assert.True(Argon2PasswordHasherOptions.Default.Iterations >= 2);
            Assert.True(Argon2PasswordHasherOptions.Default.Parallelism >= 1);
            Assert.True(Argon2PasswordHasherOptions.Default.SaltSize >= 16);
            Assert.True(Argon2PasswordHasherOptions.Default.HashSize >= 32);
        }

        private static Argon2idPasswordHasher CreateHasher(int memoryKb = 8_192, int iterations = 2)
        {
            // Low memory keeps the test suite fast; production defaults stay OWASP-level.
            var options = new Argon2PasswordHasherOptions
            {
                MemoryKb = memoryKb,
                Iterations = iterations
            };

            return new Argon2idPasswordHasher(Options.Create(options), new DefaultRandom());
        }
    }
}
