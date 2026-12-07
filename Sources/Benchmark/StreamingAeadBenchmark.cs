using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Order;
using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;
using Microsoft.AspNetCore.DataProtection;

namespace Benchmarks
{
    /// <summary>
    /// Streaming AES-256-GCM over a 10 MiB payload (chunked STREAM construction):
    /// platform-native vs Bouncy Castle chunk sealing.
    /// </summary>
    [SimpleJob(RuntimeMoniker.Net10_0)]
    [Orderer(SummaryOrderPolicy.FastestToSlowest)]
    [MemoryDiagnoser]
    [GcForce]
    public class StreamingAeadBenchmark
    {
        private const int Size = 10 * 1024 * 1024;

        private IStreamingAead _microsoft;
        private IStreamingAead _bouncyCastle;
        private byte[] _bytes;
        private ISecret _key;

        [Benchmark(Baseline = true)]
        public long Microsoft()
        {
            var output = new MemoryStream();

            _microsoft.Encrypt(_key, new MemoryStream(_bytes), output);

            return output.Length;
        }

        [Benchmark]
        public long BouncyCastle()
        {
            var output = new MemoryStream();

            _bouncyCastle.Encrypt(_key, new MemoryStream(_bytes), output);

            return output.Length;
        }

        [GlobalSetup]
        public void GlobalSetup()
        {
            _bytes = RandomNumberGenerator.GetBytes(Size);
            _key = new Secret(RandomNumberGenerator.GetBytes(AbstractStreamingAesGcm.KeySizeInBytes));
            _microsoft = new MicrosoftStreamingAesGcm();
            _bouncyCastle = new BouncyCastleStreamingAesGcm();
        }
    }
}
