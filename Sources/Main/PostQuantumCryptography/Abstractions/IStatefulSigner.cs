using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;

namespace DevOnBike.Heimdall.PostQuantumCryptography.Abstractions
{
    /// <summary>
    /// Stateful hash-based signatures (NIST SP 800-208: LMS/HSS, XMSS).
    /// <para>
    /// CRITICAL: every signature consumes a one-time key from the private key's state.
    /// The caller MUST atomically replace the stored private key with
    /// <see cref="StatefulSignatureResult.UpdatedPrivateKey"/> before releasing the
    /// signature. Signing twice with the same stored state reuses a one-time key and
    /// lets anyone forge signatures. This is why SP 800-208 restricts these schemes
    /// to controlled environments (firmware/code signing with an HSM-like keeper),
    /// not general-purpose signing — for that use ML-DSA or SLH-DSA.
    /// </para>
    /// <para>
    /// For the same reason never restore a private key from a backup, a snapshot or a replica that may be older than
    /// the last signature made with it, and never let two processes sign from copies of one key.
    /// </para>
    /// <para>
    /// Keys are binary encodings, not PKCS#8 / SubjectPublicKeyInfo: with <see cref="HssSigner"/> (HSS/LMS, Bouncy
    /// Castle), the implementation, the public key has the RFC 8554 format and the private key is Bouncy Castle's
    /// encoding of the key state. That state contains the position of the next one-time key, which is why the
    /// private key changes with every signature.
    /// </para>
    /// <para>
    /// There is no overload that takes the private key as an <c>ISecret</c>, and that is on purpose. A sealed secret
    /// does not change, so a second signature with the same object would reuse a one-time key.
    /// </para>
    /// </summary>
    public interface IStatefulSigner
    {
        /// <summary>
        /// Signs the data, consuming one one-time key. Persist
        /// <see cref="StatefulSignatureResult.UpdatedPrivateKey"/> before using the signature.
        /// Throws when the key has no one-time key left (see <see cref="GetRemainingSignatures"/>).
        /// </summary>
        StatefulSignatureResult CreateSignature(byte[] data, byte[] privateKey);

        /// <summary>
        /// Verifies a signature. Stateless — safe to call freely. <see cref="HssSigner"/> returns <c>false</c>, and
        /// does not throw, also for a signature or a public key that cannot be read.
        /// </summary>
        bool VerifySignature(byte[] data, byte[] signature, byte[] publicKey);

        /// <summary>
        /// Returns how many signatures the private key state can still produce.
        /// </summary>
        long GetRemainingSignatures(byte[] privateKey);
    }
}
