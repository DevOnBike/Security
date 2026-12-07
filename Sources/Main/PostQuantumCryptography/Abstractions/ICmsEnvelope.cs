using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PostQuantumCryptography.Abstractions
{
    /// <summary>
    /// CMS / PKCS#7 enveloped-data encryption (RFC 5652) to a certificate holder.
    /// The wire format is standard EnvelopedData, so output interoperates with
    /// any CMS-capable stack (OpenSSL, Java, S/MIME agents).
    /// </summary>
    public interface ICmsEnvelope
    {
        /// <summary>
        /// Encrypts data to the recipient's certificate and returns DER-encoded CMS EnvelopedData.
        /// </summary>
        byte[] Encrypt(X509Certificate2 recipientCertificate, byte[] data);

        /// <summary>
        /// Decrypts DER-encoded CMS EnvelopedData using a certificate with an associated private key.
        /// </summary>
        byte[] Decrypt(byte[] envelopedCms, X509Certificate2 recipientCertificateWithPrivateKey);
    }
}
