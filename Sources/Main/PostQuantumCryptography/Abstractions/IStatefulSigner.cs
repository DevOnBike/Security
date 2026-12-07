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
    /// </summary>
    public interface IStatefulSigner
    {
        /// <summary>
        /// Signs the data, consuming one one-time key. Persist
        /// <see cref="StatefulSignatureResult.UpdatedPrivateKey"/> before using the signature.
        /// </summary>
        StatefulSignatureResult CreateSignature(byte[] data, byte[] privateKey);

        /// <summary>
        /// Verifies a signature. Stateless — safe to call freely.
        /// </summary>
        bool VerifySignature(byte[] data, byte[] signature, byte[] publicKey);

        /// <summary>
        /// Returns how many signatures the private key state can still produce.
        /// </summary>
        long GetRemainingSignatures(byte[] privateKey);
    }
}
