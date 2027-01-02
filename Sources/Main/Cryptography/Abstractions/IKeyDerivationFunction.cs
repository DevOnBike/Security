using DevOnBike.Heimdall.Primitives;
namespace DevOnBike.Heimdall.Cryptography.Abstractions
{
    /// <summary>
    /// Defines a generic interface for a Key Derivation Function (KDF).
    /// <para>
    /// The implementations use the two public inputs differently. <see cref="Sp800108HmacCounterKeyDerivationFunction"/>
    /// (NIST SP 800-108, counter mode) takes them as its label and context. The HKDF pair (RFC 5869:
    /// <see cref="MicrosoftHkdfKeyDerivationFunction"/> and <see cref="BouncyCastleHkdfKeyDerivationFunction"/>, which
    /// are byte-compatible) takes <c>label</c> as the HKDF salt and <c>context</c> as the HKDF info.
    /// A key derived with one algorithm cannot be derived again with the other.
    /// </para>
    /// </summary>
    public interface IKeyDerivationFunction
    {
        /// <summary>
        /// Derives a key of a specified length from the input keying material. Throws
        /// <see cref="ArgumentOutOfRangeException"/> when <paramref name="outputLength"/> is not positive.
        /// </summary>
        /// <param name="ikm">Input Keying Material: The initial secret to derive the key from.</param>
        /// <param name="outputLength">The desired length of the derived key in bytes.</param>
        /// <param name="label">
        /// A public value that identifies the purpose for the derived keying material.
        /// The HKDF implementations use it as the salt.
        /// </param>
        /// <param name="context">
        /// A public value containing information related to the key agreement.
        /// The HKDF implementations use it as the info.
        /// </param>
        /// <returns>
        /// The derived key as a new byte array. It is secret material: wipe it after use. The garbage collector can move
        /// an ordinary array before that wipe and leave the earlier bytes behind; for a key, prefer the overload with a
        /// destination.
        /// </returns>
        byte[] DeriveKey(
            ReadOnlySpan<byte> ikm,
            int outputLength,
            ReadOnlySpan<byte> label,
            ReadOnlySpan<byte> context);

        /// <summary>
        /// Derives a key into <paramref name="destination"/>, whose length is the length of the key. Use this overload
        /// with a buffer that is wiped after use and that cannot move, for example <see cref="SafeByteArray.Create(int)"/>:
        /// the key then exists in that one place only. The result is equal to that of the other overload.
        /// <para>
        /// The implementation given here is for an implementation of this interface that was written before 11.3.0: it
        /// calls the other overload, copies the key and wipes the array. It throws
        /// <see cref="System.Security.Cryptography.CryptographicException"/> when that overload returns a key of another
        /// length than it was asked for: a shorter key must not be used as if it were the longer one. The
        /// implementations of this library derive into <paramref name="destination"/> directly.
        /// </para>
        /// </summary>
        /// <param name="ikm">Input Keying Material: The initial secret to derive the key from.</param>
        /// <param name="destination">Receives the key. It must not be empty.</param>
        /// <param name="label">A public value; the HKDF implementations use it as the salt.</param>
        /// <param name="context">A public value; the HKDF implementations use it as the info.</param>
        void DeriveKey(
            ReadOnlySpan<byte> ikm,
            Span<byte> destination,
            ReadOnlySpan<byte> label,
            ReadOnlySpan<byte> context)
        {
            var derived = DeriveKey(ikm, destination.Length, label, context);

            try
            {
                if (derived.Length != destination.Length)
                {
                    throw new System.Security.Cryptography.CryptographicException(
                        "The key derivation function returned a key of another length than it was asked for.");
                }

                derived.CopyTo(destination);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(derived);
            }
        }
    }
}
