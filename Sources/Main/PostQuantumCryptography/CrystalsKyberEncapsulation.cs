using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// Legacy name for <see cref="MlKemEncapsulation"/>. CRYSTALS-Kyber was standardized
    /// as ML-KEM in FIPS 203; new code should use <see cref="MlKemEncapsulation"/>.
    /// </summary>
    [Obsolete("CRYSTALS-Kyber was standardized as ML-KEM (FIPS 203). Use MlKemEncapsulation instead.")]
    public sealed class CrystalsKyberEncapsulation : MlKemEncapsulation
    {
        public CrystalsKyberEncapsulation(SecureRandom random, MLKemParameters parameters)
            : base(random, parameters)
        {
        }

        public CrystalsKyberEncapsulation()
        {
        }
    }
}
