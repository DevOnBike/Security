using DevOnBike.Heimdall.Primitives;

namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>
    /// The private key of a PFX file in its vault, with what finds its certificate: the identifier that the file gives it, and
    /// the public part that the key itself states (null for a key type whose encoding has none).
    /// </summary>
    internal sealed record PfxPrivateKey(SealedSecret Secret, byte[]? LocalKeyId, byte[]? PublicKey);
}
