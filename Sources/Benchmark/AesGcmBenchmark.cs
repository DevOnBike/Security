using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Order;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Randomization;
using Microsoft.AspNetCore.DataProtection;

namespace Benchmarks
{
    /// <summary>
    /// AES-256-GCM: platform-native (hardware AES-NI via CNG/OpenSSL) vs managed Bouncy Castle.
    /// </summary>
    [SimpleJob(RuntimeMoniker.Net10_0)]
    [Orderer(SummaryOrderPolicy.FastestToSlowest)]
    [MemoryDiagnoser]
    [GcForce]
    public class AesGcmBenchmark
    {
        [Params(100, 10_000, 1_000_000)]
        public int Size { get; set; }

        private IAesGcm _microsoft;
        private IAesGcm _bouncyCastle;
        private byte[] _bytes;
        private ISecret _key;

        [Benchmark(Baseline = true)]
        public byte[] Microsoft()
        {
            return _microsoft.Encrypt(_key, _bytes);
        }

        [Benchmark]
        public byte[] BouncyCastle()
        {
            return _bouncyCastle.Encrypt(_key, _bytes);
        }

        [GlobalSetup]
        public void GlobalSetup()
        {
            var random = new DefaultRandom();

            _bytes = new byte[Size];
            random.Fill(_bytes);

            _key = new Secret(RandomNumberGenerator.GetBytes(AesGcmConstants.KeySizeInBytes));
            _microsoft = new MicrosoftAesGcm(random);
            _bouncyCastle = new BouncyCastleAesGcm(random);
        }
    }
}
