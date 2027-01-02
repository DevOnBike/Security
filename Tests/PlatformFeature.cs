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
}
