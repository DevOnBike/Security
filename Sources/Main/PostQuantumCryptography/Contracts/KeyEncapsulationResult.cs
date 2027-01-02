using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;

namespace DevOnBike.Heimdall.PostQuantumCryptography.Contracts
{
    /// <summary>
    /// Represents the result of a KEM encapsulation operation. <see cref="SharedSecret"/> is secret and is not wiped
    /// by this class: overwrite it once the key derived from it exists. <see cref="Create"/> keeps the arrays it is
    /// given; it does not copy them.
    /// </summary>
    public class KeyEncapsulationResult : IEncapsulationResult
    {
        /// <inheritdoc />
        public byte[] SharedSecret { get; }

        /// <inheritdoc />
        public byte[] Encapsulation { get; }

        // No code of the library calls this. It stays for code that makes the object through a constructor that is not
        // public, as it could before the library was compiled with nullable reference types.
        private KeyEncapsulationResult()
        {
            SharedSecret = null!;
            Encapsulation = null!;
        }

        private KeyEncapsulationResult(byte[] sharedSecret, byte[] encapsulation)
        {
            SharedSecret = sharedSecret;
            Encapsulation = encapsulation;
        }

        public static KeyEncapsulationResult Create(byte[] sharedSecret, byte[] encapsulation)
        {
            return new KeyEncapsulationResult(sharedSecret, encapsulation);
        }
    }
}

