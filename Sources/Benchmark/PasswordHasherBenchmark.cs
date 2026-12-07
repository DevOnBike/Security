using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Order;
using DevOnBike.Heimdall.Hashing;
using DevOnBike.Heimdall.Hashing.Abstractions;
using DevOnBike.Heimdall.Randomization;

namespace Benchmarks
{
    /// <summary>
    /// Password hashing at the library's production defaults:
    /// Argon2id (OWASP m=19 MiB, t=2, p=1) vs PBKDF2-HMAC-SHA256 (600 000 iterations).
    /// Both are deliberately slow — expect tens of milliseconds per call.
    /// </summary>
    [SimpleJob(RuntimeMoniker.Net10_0)]
    [Orderer(SummaryOrderPolicy.FastestToSlowest)]
    [MemoryDiagnoser]
    [GcForce]
    public class PasswordHasherBenchmark
    {
        private const string Password = "benchmark-password-123!";

        private IPasswordHasher _argon2id;
        private IPasswordHasher _pbkdf2;

        [Benchmark(Baseline = true)]
        public string Argon2id()
        {
            return _argon2id.Hash(Password);
        }

        [Benchmark]
        public string Pbkdf2()
        {
            return _pbkdf2.Hash(Password);
        }

        [GlobalSetup]
        public void GlobalSetup()
        {
            _argon2id = new Argon2idPasswordHasher(new DefaultRandom());
            _pbkdf2 = new Pbkdf2PasswordHasher(new DefaultRandom());
        }
    }
}
