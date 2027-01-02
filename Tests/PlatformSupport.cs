using System.Security.Cryptography;

namespace DevOnBike.Security.Tests
{
    /// <summary>Asks the platform once, in one place, so a test and its data agree on what runs.</summary>
    public static class PlatformSupport
    {
        public static bool Has(PlatformFeature feature) => feature switch
        {
#pragma warning disable SYSLIB5006 // experimental API of the platform
            PlatformFeature.MlKem => MLKem.IsSupported,
            PlatformFeature.MlDsa => MLDsa.IsSupported,
            PlatformFeature.SlhDsa => SlhDsa.IsSupported,
#if NET11_0_OR_GREATER
            PlatformFeature.CompositeMlKem => CompositeMLKem.IsAlgorithmSupported(CompositeMLKemAlgorithm.MLKem768WithECDiffieHellmanP256),
            PlatformFeature.Hpke => HpkeSuite() != null,
#endif
#pragma warning restore SYSLIB5006
            _ => false
        };

#if NET11_0_OR_GREATER
#pragma warning disable SYSLIB5009 // HPKE of the platform is experimental
        /// <summary>
        /// A suite of HPKE that this machine has: the recommended one of <c>MicrosoftHpke</c>, or the classical
        /// P-256 suite where the platform has no ML-KEM. Null where it has neither.
        /// </summary>
        public static HpkeSuite HpkeSuite()
        {
            HpkeSuite[] suites =
            [
                DevOnBike.Heimdall.Cryptography.MicrosoftHpke.RecommendedSuite,
                new HpkeSuite(HpkeKem.DHKEM_P256_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.AES_256_GCM)
            ];

            foreach (var suite in suites)
            {
                if (Hpke.IsSupported(suite))
                {
                    return suite;
                }
            }

            return null;
        }
#pragma warning restore SYSLIB5009
#endif
    }
}
