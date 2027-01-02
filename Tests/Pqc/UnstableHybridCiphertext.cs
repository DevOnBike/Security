using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// A ciphertext of a caller's own type whose payload is there at the first read and <c>null</c> at each later one.
    /// A recipient that reads the property again after its check gets a value that it did not check.
    /// </summary>
    internal sealed class UnstableHybridCiphertext(IHybridCiphertext source) : IHybridCiphertext
    {
        private int _reads;

        public int ReadsOfTheCiphertext => _reads;

        public byte[] ClassicalEncapsulation => source.ClassicalEncapsulation;

        public byte[] PqcEncapsulation => source.PqcEncapsulation;

        public byte[] Ciphertext => Interlocked.Increment(ref _reads) == 1 ? source.Ciphertext : null;

        public byte[] Nonce => source.Nonce;
    }
}
