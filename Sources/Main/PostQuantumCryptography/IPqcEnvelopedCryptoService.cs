using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// Hybrid (classical + post-quantum) envelope encryption for one recipient, whose key pairs the service holds:
    /// every message gets a new data key, and that key is wrapped under a key agreed through both ECDH and a KEM.
    /// <see cref="PqcEnvelopedCryptoService"/> is the implementation and describes the construction.
    /// <para>
    /// Format change: since 11.2.0 the wrapping key is bound to both encapsulations of the envelope. Envelopes
    /// written by 11.2.0 and later cannot be read by earlier versions of the library. Envelopes written by earlier
    /// versions are still read, unless the service is created with <c>acceptLegacyKeyDerivation: false</c>.
    /// </para>
    /// </summary>
    public interface IPqcEnvelopedCryptoService
    {
        /// <summary>
        /// Encrypts <paramref name="toEncrypt"/> to the recipient's public keys. <paramref name="aad"/> (it may be
        /// <c>null</c>) is authenticated with the data and with the wrapped data key, but it is not encrypted: the
        /// envelope carries it in the clear, as the same array, in <see cref="PqcEnvelopedEncryptedData.Aad"/>.
        /// </summary>
        PqcEnvelopedEncryptedData Encrypt(byte[] toEncrypt, byte[] aad);

        /// <summary>
        /// Opens an envelope with the recipient's private keys. The associated data is taken from the envelope, so
        /// this proves that <see cref="PqcEnvelopedEncryptedData.Aad"/> is the value the envelope was made with, not
        /// that it is the value the caller expects: compare it where that matters.
        /// <para>
        /// <see cref="PqcEnvelopedCryptoService"/> raises a <see cref="System.Security.Cryptography.CryptographicException"/>
        /// when the envelope does not authenticate (an altered field, or other keys than it was made for) and when its
        /// classical encapsulation is not a usable public key, and also when the encrypted data, the wrapped key or
        /// the classical encapsulation is missing (<c>null</c>, as a deserializer leaves a field that the sender left
        /// out) or the wrapped key does not have a key length of AES. A post-quantum encapsulation, a nonce or a tag
        /// that is missing or has an impossible length is an <see cref="ArgumentException"/>, and an envelope that is
        /// <c>null</c> an <see cref="ArgumentNullException"/>. Treat every exception as "not decrypted".
        /// </para>
        /// </summary>
        byte[] Decrypt(PqcEnvelopedEncryptedData encrypted);
    }
}