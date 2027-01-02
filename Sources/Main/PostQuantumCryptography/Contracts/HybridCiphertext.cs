using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;

namespace DevOnBike.Heimdall.PostQuantumCryptography.Contracts
{
    /// <summary>
    /// Default container for the output of <c>IHybridEncryptor</c>.
    /// <see cref="Ciphertext"/> carries the AEAD ciphertext with the
    /// authentication tag appended at the end.
    /// <para>
    /// No field is secret, and all four are needed to decrypt. The class does not define a serialised form; when you
    /// store or send the fields, keep each one byte for byte (see <see cref="IHybridCiphertext"/>).
    /// </para>
    /// </summary>
    public class HybridCiphertext : IHybridCiphertext
    {
        /// <inheritdoc />
        public byte[] ClassicalEncapsulation { get; init; } = null!; // required: the type does not enforce it

        /// <inheritdoc />
        public byte[] PqcEncapsulation { get; init; } = null!; // required: the type does not enforce it

        /// <inheritdoc />
        public byte[] Ciphertext { get; init; } = null!; // required: the type does not enforce it

        /// <inheritdoc />
        public byte[] Nonce { get; init; } = null!; // required: the type does not enforce it
    }
}
