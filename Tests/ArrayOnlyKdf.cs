using System.Security.Cryptography;
using DevOnBike.Heimdall.Cryptography.Abstractions;

namespace DevOnBike.Security.Tests
{
    /// <summary>
    /// HKDF-SHA256 as an implementation of the interface looked before 11.3.0: the array overload only. With
    /// <paramref name="returned"/> it returns a key of that length whatever the request is, which is a defect.
    /// </summary>
    internal sealed class ArrayOnlyKdf(int? returned = null) : IKeyDerivationFunction
    {
        public byte[] LastReturned { get; private set; }

        public byte[] DeriveKey(ReadOnlySpan<byte> ikm, int outputLength, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context)
        {
            LastReturned = new byte[returned ?? outputLength];

            HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, LastReturned, salt: label, info: context);

            return LastReturned;
        }
    }
}
