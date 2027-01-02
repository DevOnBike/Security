using System.Security.Cryptography;

namespace DevOnBike.Security.Tests
{
    /// <summary>An algorithm that the cryptography library of the machine must supply.</summary>
    public enum PlatformFeature
    {
        /// <summary>ML-KEM of the platform (Windows with support for it, Linux with OpenSSL 3.5 or later).</summary>
        MlKem,

        /// <summary>ML-DSA of the platform (Windows with support for it, Linux with OpenSSL 3.5 or later).</summary>
        MlDsa,

        /// <summary>SLH-DSA of the platform (Linux with OpenSSL 3.5 or later).</summary>
        SlhDsa,

        /// <summary>Composite ML-KEM of the platform (.NET 11).</summary>
        CompositeMlKem,

        /// <summary>HPKE of the platform (.NET 11), with one suite at least: see <c>PlatformSupport.HpkeSuite</c>.</summary>
        Hpke
    }

    /// <summary>Asks the platform once, in one place, so a test and its data agree on what runs.</summary>
    public static partial class PlatformSupport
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
    }

#if NET11_0_OR_GREATER
#pragma warning disable SYSLIB5009 // HPKE of the platform is experimental
    public static partial class PlatformSupport
    {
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
    }
#pragma warning restore SYSLIB5009
#endif

    /// <summary>
    /// A test that needs an algorithm of the platform. Where the platform does not have it, the test is reported as
    /// skipped, with the reason, and never as passed: a test that returns early reports "passed" and proves nothing.
    /// </summary>
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class RequiresPlatformFactAttribute : FactAttribute
    {
        public RequiresPlatformFactAttribute(PlatformFeature feature)
        {
            if (!PlatformSupport.Has(feature))
            {
                Skip = $"The cryptography library of this machine, or this target framework, has no {feature}: the tests for it did not run here.";
            }
        }
    }
}
