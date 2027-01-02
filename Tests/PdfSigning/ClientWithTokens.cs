using System.Security.Cryptography;
using DevOnBike.Heimdall.PdfSigning.Abstractions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>Gives the time-stamp token that <paramref name="create"/> makes, whatever was asked for.</summary>
    internal sealed class ClientWithTokens(Func<byte[]> create) : ITimestampClient
    {
        public byte[] GetTimestampToken(byte[] messageImprint, HashAlgorithmName hashAlgorithm) => create();

        public Task<byte[]> GetTimestampTokenAsync(byte[] messageImprint, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken = default) =>
            Task.FromResult(create());
    }
}
