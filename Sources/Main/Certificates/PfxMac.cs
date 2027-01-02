using System.Security.Cryptography;

namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>The MAC of a PFX file and how its key is derived, as the file states them.</summary>
    internal sealed record PfxMac(HashAlgorithmName Hash, byte[] Value, byte[] Salt, int Iterations);
}
