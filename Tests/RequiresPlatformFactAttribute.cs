using System.Security.Cryptography;

namespace DevOnBike.Security.Tests
{
    /// <summary>An algorithm that the cryptography library of the machine must supply.</summary>
    public enum PlatformFeature
    {
        /// <summary>ML-KEM of the platform (Windows with support for it, Linux with OpenSSL 3.5 or later).</summary>
        MlKem,

        /// <summary>Composite ML-KEM of the platform (.NET 11).</summary>
        CompositeMlKem
    }

    /// <summary>Asks the platform once, in one place, so a test and its data agree on what runs.</summary>
    public static class PlatformSupport
    {
        public static bool Has(PlatformFeature feature) => feature switch
        {
#pragma warning disable SYSLIB5006 // experimental API of the platform
            PlatformFeature.MlKem => MLKem.IsSupported,
#if NET11_0_OR_GREATER
            PlatformFeature.CompositeMlKem => CompositeMLKem.IsAlgorithmSupported(CompositeMLKemAlgorithm.MLKem768WithECDiffieHellmanP256),
#endif
#pragma warning restore SYSLIB5006
            _ => false
        };
    }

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
