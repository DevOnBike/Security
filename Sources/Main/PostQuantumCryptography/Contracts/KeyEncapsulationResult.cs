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

        private KeyEncapsulationResult()
        {
            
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

