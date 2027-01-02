using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Exceptions;
using DevOnBike.Heimdall.Hashing;
using DevOnBike.Heimdall.Randomization;
using Microsoft.Extensions.Options;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Security.Tests.Hashing
{
    /// <summary>
    /// Stored password records are not trusted input: a leaked or tampered store, an import from elsewhere or a config change can
    /// put anything there. These tests use <b>genuine</b> records (the hash really matches the password) with parameters outside the
    /// bounds, so the only thing that can make Verify say no is the bound itself.
    /// </summary>
    public sealed class HostileRecordTests
    {
        private const string Password = "correct horse battery staple";

        private static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=');

        private static Pbkdf2PasswordHasher Pbkdf2(Action<PasswordHasherOptions> configure = null)
        {
            var options = new PasswordHasherOptions { Iterations = 2_000 };

            configure?.Invoke(options);

            return new Pbkdf2PasswordHasher(Options.Create(options), HashAlgorithmName.SHA256, new DefaultRandom());
        }

        private static string Pbkdf2Record(int iterations, int saltSize, int hashSize, string iterationText = null)
        {
            var salt = RandomNumberGenerator.GetBytes(saltSize);
            var hash = Rfc2898DeriveBytes.Pbkdf2(Password, salt, iterations, HashAlgorithmName.SHA256, hashSize);

            return $"$pbkdf2-sha256$i={iterationText ?? iterations.ToString()}${B64(salt)}${B64(hash)}";
        }

        private static Argon2idPasswordHasher Argon2(Action<Argon2PasswordHasherOptions> configure = null)
        {
            var options = new Argon2PasswordHasherOptions();

            configure?.Invoke(options);

            return new Argon2idPasswordHasher(Options.Create(options), new DefaultRandom());
        }

        private static string Argon2Record(int memoryKb, int iterations, int parallelism, int saltSize = 16, int hashSize = 32, string shape = null)
        {
            var salt = RandomNumberGenerator.GetBytes(saltSize);
            var generator = new Argon2BytesGenerator();

            generator.Init(new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
                .WithVersion(Argon2Parameters.Version13).WithMemoryAsKB(memoryKb).WithIterations(iterations).WithParallelism(parallelism).WithSalt(salt).Build());

            var hash = new byte[hashSize];

            generator.GenerateBytes(Encoding.UTF8.GetBytes(Password), hash);

            return string.Format(shape ?? "$argon2id$v=19$m={0},t={1},p={2}${3}${4}", memoryKb, iterations, parallelism, B64(salt), B64(hash));
        }

        // ------------------------------------------------------------------ PBKDF2

        [Fact]
        public void Pbkdf2_Should_AcceptGenuineRecords_AtTheBounds()
        {
            var hasher = Pbkdf2();

            Assert.True(hasher.Verify(Password, Pbkdf2Record(1_000, 8, 16)));
            Assert.True(hasher.Verify(Password, Pbkdf2Record(2_000, 64, 64)));
            Assert.True(hasher.Verify(Password, hasher.Hash(Password)));

            var bounded = Pbkdf2(o => { o.Iterations = 5_000; o.MaxIterationsOnVerify = 5_000; });

            Assert.True(bounded.Verify(Password, Pbkdf2Record(5_000, 16, 32)));
            Assert.False(bounded.Verify(Password, Pbkdf2Record(5_001, 16, 32)));
            Assert.False(Pbkdf2().Verify(Password, Pbkdf2Record(999, 16, 32)));
        }

        [Fact]
        public void Pbkdf2_Should_KeepVerifyingTheLegacyFormat()
        {
            var salt = RandomNumberGenerator.GetBytes(32);
            var hash = Rfc2898DeriveBytes.Pbkdf2(Password, salt, 5_000, HashAlgorithmName.SHA256, 32);

            Assert.True(Pbkdf2().Verify(Password, $"5000;{Convert.ToBase64String(salt)};{Convert.ToBase64String(hash)}"));
        }

        [Theory]
        [InlineData(8, 1000)]   // a 1000-byte hash: 32 PBKDF2 blocks, i.e. the work of 32 verifications at the iteration bound
        [InlineData(8, 65)]
        [InlineData(1000, 32)]
        [InlineData(65, 32)]
        public void Pbkdf2_Should_RejectOversizedSaltOrHash(int saltSize, int hashSize)
        {
            var record = Pbkdf2Record(1_000, saltSize, hashSize);

            Assert.False(Pbkdf2().Verify(Password, record));
            Assert.True(Pbkdf2(o => { o.MaxSaltSizeOnVerify = 1024; o.MaxHashSizeOnVerify = 1024; }).Verify(Password, record)); // the bound is the only reason
        }

        [Theory]
        [InlineData(7, 32)]
        [InlineData(8, 15)]
        public void Pbkdf2_Should_RejectDegenerateRecords(int saltSize, int hashSize)
        {
            Assert.False(Pbkdf2().Verify(Password, Pbkdf2Record(1_000, saltSize, hashSize)));
        }

        [Fact]
        public void Pbkdf2_Should_RejectIterationsOutsideTheBounds()
        {
            var hasher = Pbkdf2();

            Assert.False(hasher.Verify(Password, Pbkdf2Record(999, 16, 32)));
            Assert.False(hasher.Verify(Password, "$pbkdf2-sha256$i=2147483647$c2FsdHNhbHRzYWx0$" + B64(new byte[32])));
            Assert.False(hasher.Verify(Password, "$pbkdf2-sha256$i=99999999999999999999$c2FsdHNhbHRzYWx0$" + B64(new byte[32])));
        }

        [Theory]
        [InlineData("+1000")]
        [InlineData(" 1000")]
        [InlineData("1000 ")]
        [InlineData("1_000")]
        [InlineData("-1000")]
        public void Pbkdf2_Should_ParseNumbersStrictly(string iterations)
        {
            // int.TryParse with default styles accepted signs and surrounding blanks, so a second spelling of the same record existed
            Assert.False(Pbkdf2().Verify(Password, Pbkdf2Record(1_000, 16, 32, iterationText: iterations)));
        }

        [Theory]
        [InlineData("+1000")]
        [InlineData(" 1000")]
        [InlineData("1000 ")]
        [InlineData("-1000")]
        public void Pbkdf2_Should_ParseLegacyNumbersStrictly(string iterations)
        {
            var salt = RandomNumberGenerator.GetBytes(32);
            var hash = Rfc2898DeriveBytes.Pbkdf2(Password, salt, 1_000, HashAlgorithmName.SHA256, 32);
            var record = $"{iterations};{Convert.ToBase64String(salt)};{Convert.ToBase64String(hash)}";

            Assert.False(Pbkdf2().Verify(Password, record));
            Assert.True(Pbkdf2().Verify(Password, record.Replace(iterations, "1000")));
        }

        // A record states its three costs, and a record that lacks one of them is not a record with a default:
        // the field that is missing here has the value that the hasher would use, so only the parser can refuse it.
        [Theory]
        [InlineData("m")]
        [InlineData("t")]
        [InlineData("p")]
        public void Argon2_Should_RefuseARecordThatLacksOneOfItsCosts(string field)
        {
            var hasher = Argon2();
            var record = hasher.Hash(Password);
            var costs = System.Text.RegularExpressions.Regex.Match(record, @"m=\d+,t=\d+,p=\d+").Value;
            var parts = costs.Split(',');

            Assert.Equal(3, parts.Length);
            Assert.True(hasher.Verify(Password, record));

            var without = string.Join(",", parts.Where(x => !x.StartsWith(field + "=", StringComparison.Ordinal)));
            var renamed = costs.Replace(field + "=", "x=", StringComparison.Ordinal);
            var empty = string.Join(",", parts.Select(x => x.StartsWith(field + "=", StringComparison.Ordinal) ? field + "=" : x));

            Assert.False(hasher.Verify(Password, record.Replace(costs, without, StringComparison.Ordinal)));
            Assert.False(hasher.Verify(Password, record.Replace(costs, renamed, StringComparison.Ordinal)));
            Assert.False(hasher.Verify(Password, record.Replace(costs, empty, StringComparison.Ordinal)));
        }

        [Fact]
        public void Options_Should_BeCheckedAgainWhenHashing()
        {
            // the options object is mutable and Argon2PasswordHasherOptions.Default is shared: a later change must not
            // quietly start creating records that Verify refuses
            var pbkdf2 = new PasswordHasherOptions { Iterations = 2_000 };
            var hasher = new Pbkdf2PasswordHasher(Options.Create(pbkdf2), HashAlgorithmName.SHA256, new DefaultRandom());

            pbkdf2.Iterations = 10;

            Assert.Throws<ArgumentException>(() => hasher.Hash(Password));

            var argon = new Argon2PasswordHasherOptions();
            var argonHasher = new Argon2idPasswordHasher(Options.Create(argon), new DefaultRandom());

            argon.MemoryKb = 1_024;

            Assert.Throws<ArgumentException>(() => argonHasher.Hash(Password));
        }

        [Fact]
        public void Pbkdf2_Should_RejectHugeRecordsWithoutWork()
        {
            var hasher = Pbkdf2();
            var stopwatch = Stopwatch.StartNew();

            Assert.False(hasher.Verify(Password, "$pbkdf2-sha256$i=1000$" + new string('A', 50_000_000) + "$" + new string('A', 44)));
            Assert.False(hasher.Verify(Password, "1000;" + new string('A', 50_000_000) + ";AAAA"));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(2), stopwatch.Elapsed.ToString());
        }

        [Fact]
        public void Pbkdf2_Should_NotTurnRealFailuresIntoWrongPassword()
        {
            var options = new ArmedOptions<PasswordHasherOptions>(new PasswordHasherOptions { Iterations = 2_000 });
            var hasher = new Pbkdf2PasswordHasher(options, HashAlgorithmName.SHA256, new DefaultRandom());
            var record = hasher.Hash(Password);

            options.Armed = true; // from now on reading the options throws InvalidOperationException (stands for OutOfMemory and the like)

            Assert.Throws<InvalidOperationException>(() => hasher.Verify(Password, record));
        }

        [Fact]
        public void Pbkdf2_Should_RejectConfigurationsThatCreateUnverifiableHashes()
        {
            Assert.Throws<ArgumentException>(() => Pbkdf2(o => o.Iterations = 999));                       // below MinIterationsOnVerify
            Assert.Throws<ArgumentException>(() => Pbkdf2(o => o.Iterations = 10_000_001));
            Assert.Throws<ArgumentException>(() => Pbkdf2(o => o.SaltSize = 4));
            Assert.Throws<ArgumentException>(() => Pbkdf2(o => o.SaltSize = 65));
            Assert.Throws<ArgumentException>(() => Pbkdf2(o => o.HashSize = 8));
            Assert.Throws<ArgumentException>(() => Pbkdf2(o => o.HashSize = 4096));
            Assert.Throws<ArgumentException>(() => Pbkdf2(o => o.MinIterationsOnVerify = 0));
            Assert.Throws<ArgumentException>(() => Pbkdf2(o => { o.MinIterationsOnVerify = 5_000; o.MaxIterationsOnVerify = 4_000; }));
            Assert.Throws<ArgumentException>(() => Pbkdf2(o => o.Delimiter = '$'));
            Assert.Throws<ArgumentException>(() => Pbkdf2(o => o.Delimiter = 'A'));
            Assert.Throws<ArgumentException>(() => Pbkdf2(o => o.Delimiter = '='));
            Assert.Throws<ArgumentException>(() => Pbkdf2(o => o.Delimiter = '+'));
            Assert.NotNull(Pbkdf2(o => o.Delimiter = '-'));   // not Base64 characters, so legal as legacy delimiters
            Assert.NotNull(Pbkdf2(o => o.Delimiter = ':'));
            Assert.Throws<ArgumentException>(() => Pbkdf2(o => o.MaxHashSizeOnVerify = 100_000));

            Assert.Throws<UnsupportedAlgorithmException>(() => new Pbkdf2PasswordHasher(Options.Create(new PasswordHasherOptions()), HashAlgorithmName.MD5, new DefaultRandom()));
            Assert.Throws<ArgumentNullException>(() => new Pbkdf2PasswordHasher(null, HashAlgorithmName.SHA256, new DefaultRandom()));
            Assert.Throws<ArgumentNullException>(() => new Pbkdf2PasswordHasher(Options.Create(new PasswordHasherOptions()), HashAlgorithmName.SHA256, null));
        }

        [Fact]
        public void Pbkdf2_Defaults_Should_BeAValidConfiguration()
        {
            Assert.NotNull(new Pbkdf2PasswordHasher(new DefaultRandom()));
            Assert.NotNull(Pbkdf2(o => o.Iterations = 10_000_000));
        }

        // ------------------------------------------------------------------ Argon2id

        [Fact]
        public void Argon2_Should_AcceptGenuineRecords_UpToTheDerivedBounds()
        {
            var hasher = Argon2(); // defaults: m = 19 456 KiB, t = 2, p = 1  =>  bounds 256 MiB (the floor), 8 passes, 8 lanes

            Assert.True(hasher.Verify(Password, hasher.Hash(Password)));
            Assert.True(hasher.Verify(Password, Argon2Record(8_192, 1, 1)));
            Assert.True(hasher.Verify(Password, Argon2Record(262_144, 3, 1))); // libsodium "moderate"
            Assert.True(hasher.Verify(Password, Argon2Record(8_192, 8, 8)));
            Assert.True(hasher.Verify(Password, Argon2Record(65_536, 3, 4))); // RFC 9106 second recommendation
            Assert.True(hasher.Verify(Password, Argon2Record(65_536, 4, 1))); // PHP default

            // a stronger configuration raises the bounds with it
            Assert.True(Argon2(o => o.MemoryKb = 131_072).Verify(Password, Argon2Record(8_192, 1, 1)));
        }

        [Theory]
        [InlineData(262_145, 1, 1)]   // one KiB above the derived memory bound
        [InlineData(8_192, 9, 1)]
        [InlineData(8_192, 1, 9)]
        public void Argon2_Should_RejectGenuineRecordsAboveTheDerivedBounds(int memoryKb, int iterations, int parallelism)
        {
            var record = Argon2Record(memoryKb, iterations, parallelism);

            Assert.False(Argon2().Verify(Password, record));
            Assert.True(Argon2(o => { o.MaxMemoryKbOnVerify = 300_000; o.MaxIterationsOnVerify = 32; o.MaxParallelismOnVerify = 16; }).Verify(Password, record)); // only the bound said no
        }

        [Fact]
        public void Argon2_Should_NotAllocateForAbsurdRecords()
        {
            // the old defaults accepted up to 1 GiB and 16 passes from any stored record
            var hasher = Argon2();
            var stopwatch = Stopwatch.StartNew();

            Assert.False(hasher.Verify(Password, "$argon2id$v=19$m=1048576,t=16,p=8$c2FsdHNhbHRzYWx0$" + B64(new byte[32])));
            Assert.False(hasher.Verify(Password, "$argon2id$v=19$m=2147483647,t=2147483647,p=2147483647$c2FsdHNhbHRzYWx0$" + B64(new byte[32])));
            Assert.False(hasher.Verify(Password, "$argon2id$v=19$m=99999999999999999999,t=1,p=1$c2FsdHNhbHRzYWx0$" + B64(new byte[32])));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(1), stopwatch.Elapsed.ToString());
        }

        [Theory]
        [InlineData(16, 1000)]
        [InlineData(1000, 32)]
        [InlineData(16, 65)]
        [InlineData(65, 32)]
        public void Argon2_Should_RejectOversizedSaltOrHash(int saltSize, int hashSize)
        {
            var record = Argon2Record(8_192, 1, 1, saltSize, hashSize);

            Assert.False(Argon2().Verify(Password, record));
            Assert.True(Argon2(o => { o.MaxSaltSizeOnVerify = 1024; o.MaxHashSizeOnVerify = 1024; }).Verify(Password, record));
        }

        [Theory]
        [InlineData("$argon2id$$v=19$m={0},t={1},p={2}${3}${4}")]     // empty segment (the old parser dropped empty segments)
        [InlineData("$argon2id$v=19$$m={0},t={1},p={2}${3}${4}")]
        [InlineData("$argon2id$v=19$m=+{0},t={1},p={2}${3}${4}")]     // sign
        [InlineData("$argon2id$v=19$m= {0},t={1},p={2}${3}${4}")]     // blank
        [InlineData("$argon2id$v=19$m={0},t={1},p={2}${3}${4}$")]     // trailing segment
        [InlineData("argon2id$v=19$m={0},t={1},p={2}${3}${4}")]       // no leading $
        public void Argon2_Should_RequireTheExactRecordShape(string shape)
        {
            Assert.False(Argon2().Verify(Password, Argon2Record(8_192, 2, 1, shape: shape)));
        }

        [Fact]
        public void Argon2_Should_RejectHugeRecordsWithoutWork()
        {
            var stopwatch = Stopwatch.StartNew();

            Assert.False(Argon2().Verify(Password, "$argon2id$v=19$m=8192,t=2,p=1$" + new string('A', 50_000_000) + "$" + new string('A', 44)));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(2), stopwatch.Elapsed.ToString());
        }

        [Fact]
        public void Argon2_Should_NotTurnRealFailuresIntoWrongPassword()
        {
            var options = new ArmedOptions<Argon2PasswordHasherOptions>(new Argon2PasswordHasherOptions());
            var hasher = new Argon2idPasswordHasher(options, new DefaultRandom());
            var record = Argon2Record(8_192, 2, 1);

            options.Armed = true;

            Assert.Throws<InvalidOperationException>(() => hasher.Verify(Password, record));
        }

        [Fact]
        public void Argon2_Should_RejectConfigurationsThatCreateUnverifiableHashes()
        {
            Assert.Throws<ArgumentException>(() => Argon2(o => o.MemoryKb = 4_096));                         // below MinMemoryKbOnVerify
            Assert.Throws<ArgumentException>(() => Argon2(o => o.MemoryKb = 2_000_000));
            Assert.Throws<ArgumentException>(() => Argon2(o => o.Iterations = 0));
            Assert.Throws<ArgumentException>(() => Argon2(o => o.Iterations = 100));
            Assert.Throws<ArgumentException>(() => Argon2(o => o.Parallelism = 0));
            Assert.Throws<ArgumentException>(() => Argon2(o => { o.MemoryKb = 8_192; o.Parallelism = 2_000; o.MaxParallelismOnVerify = 64; }));
            Assert.Throws<ArgumentException>(() => Argon2(o => o.MaxParallelismOnVerify = 1_000));
            Assert.Throws<ArgumentException>(() => Argon2(o => o.MaxMemoryKbOnVerify = 2_000_000));
            Assert.Throws<ArgumentException>(() => Argon2(o => o.MaxMemoryKbOnVerify = 10_000));            // below the configured MemoryKb
            Assert.Throws<ArgumentException>(() => Argon2(o => o.MaxIterationsOnVerify = 1));               // below the configured Iterations
            Assert.Throws<ArgumentException>(() => Argon2(o => o.MinIterationsOnVerify = 0));
            Assert.Throws<ArgumentException>(() => Argon2(o => o.SaltSize = 4));
            Assert.Throws<ArgumentException>(() => Argon2(o => o.HashSize = 8));
            Assert.Throws<ArgumentException>(() => Argon2(o => o.HashSize = 1_000));

            Assert.Throws<ArgumentNullException>(() => new Argon2idPasswordHasher(null, new DefaultRandom()));
            Assert.Throws<ArgumentNullException>(() => new Argon2idPasswordHasher(Options.Create(new Argon2PasswordHasherOptions()), null));
        }

        [Fact]
        public void Argon2_Defaults_Should_BeAValidConfiguration()
        {
            Assert.NotNull(new Argon2idPasswordHasher(new DefaultRandom()));
            Assert.NotNull(Argon2(o => { o.MemoryKb = 65_536; o.Iterations = 3; o.Parallelism = 4; }));
        }

        /// <summary>Behaves normally until <see cref="Armed"/>, then every read throws a non-parse exception.</summary>
        private sealed class ArmedOptions<T>(T value) : IOptions<T> where T : class
        {
            public bool Armed { get; set; }

            public T Value => Armed ? throw new InvalidOperationException("simulated failure") : value;
        }
    }
}
