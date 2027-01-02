using System.Security.Cryptography;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>Records how often the key was read at the moment of the request, and if its buffer held zeros.</summary>
    internal sealed class ClientThatLooksAtTheKey(RecordingSecret key) : ITimestampClient
    {
        public (int Reads, bool Wiped) Seen { get; private set; }

        public byte[] GetTimestampToken(byte[] digest, HashAlgorithmName hashAlgorithm)
        {
            Seen = (key.Reads, key.LastBuffer.All(b => b == 0));

            throw new TimeoutException();
        }

        public Task<byte[]> GetTimestampTokenAsync(byte[] digest, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken = default)
        {
            return Task.FromResult(GetTimestampToken(digest, hashAlgorithm));
        }
    }
}
