using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Contracts;
using DevOnBike.Heimdall.Primitives;
using Org.BouncyCastle.Pqc.Crypto.Lms;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// HSS/LMS (NIST SP 800-208, RFC 8554) stateful hash-based signatures using
    /// Bouncy Castle. Read the <see cref="IStatefulSigner"/> contract before use:
    /// the updated private key returned from <see cref="CreateSignature"/> MUST
    /// replace the stored key, atomically, before the signature is released.
    /// </summary>
    public class HssSigner : IStatefulSigner
    {
        /// <inheritdoc />
        public StatefulSignatureResult CreateSignature(byte[] data, byte[] privateKey)
        {
            var keyParams = HssPrivateKeyParameters.GetInstance(privateKey);

            // consumes one OTS key: the index inside keyParams advances
            var signature = Hss.GenerateSignature(keyParams, data);

            return new StatefulSignatureResult
            {
                Signature = signature.GetEncoded(),
                UpdatedPrivateKey = SecretBytes.Own(keyParams.GetEncoded()),
                RemainingSignatures = keyParams.GetUsagesRemaining(),
            };
        }

        /// <inheritdoc />
        public bool VerifySignature(byte[] data, byte[] signature, byte[] publicKey)
        {
            try
            {
                var keyParams = HssPublicKeyParameters.GetInstance(publicKey);
                var parsed = HssSignature.GetInstance(signature, keyParams.Level);

                return Hss.VerifySignature(keyParams, parsed, data);
            }
            catch (Exception)
            {
                return false; // malformed signature or key
            }
        }

        /// <inheritdoc />
        public long GetRemainingSignatures(byte[] privateKey)
        {
            return HssPrivateKeyParameters.GetInstance(privateKey).GetUsagesRemaining();
        }
    }
}
