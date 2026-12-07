using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;

namespace DevOnBike.Heimdall.PostQuantumCryptography.Contracts
{
    /// <summary>
    /// Default container for the output of <c>IHybridEncryptor</c>.
    /// <see cref="Ciphertext"/> carries the AEAD ciphertext with the
    /// authentication tag appended at the end.
    /// </summary>
    public class HybridCiphertext : IHybridCiphertext
    {
        /// <inheritdoc />
        public byte[] ClassicalEncapsulation { get; init; }

        /// <inheritdoc />
        public byte[] PqcEncapsulation { get; init; }

        /// <inheritdoc />
        public byte[] Ciphertext { get; init; }

        /// <inheritdoc />
        public byte[] Nonce { get; init; }
    }
}
