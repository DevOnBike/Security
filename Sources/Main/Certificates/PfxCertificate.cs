using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>
    /// A certificate of a PFX file, with its public key (the content of <c>subjectPublicKey</c>) and with the identifier that joins
    /// it to a key of the file (null when it has none).
    /// </summary>
    internal sealed record PfxCertificate(X509Certificate2 Certificate, byte[] PublicKey, byte[]? LocalKeyId);
}
