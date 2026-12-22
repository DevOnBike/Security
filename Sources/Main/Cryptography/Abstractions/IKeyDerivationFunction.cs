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
        /// <returns>The derived key as a new byte array. It is secret material: wipe it after use.</returns>
        byte[] DeriveKey(
            ReadOnlySpan<byte> ikm,
            int outputLength,
            ReadOnlySpan<byte> label,
            ReadOnlySpan<byte> context);
    }
}
