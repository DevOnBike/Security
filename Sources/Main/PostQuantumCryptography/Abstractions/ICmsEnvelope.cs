using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PostQuantumCryptography.Abstractions
{
    /// <summary>
    /// CMS / PKCS#7 enveloped-data encryption (RFC 5652) to a certificate holder.
    /// The wire format is standard EnvelopedData, so output interoperates with
    /// any CMS-capable stack (OpenSSL, Java, S/MIME agents).
    /// <para>
    /// EnvelopedData gives confidentiality only: it does not say who the sender was, and the content encryption of
    /// the implementation is not authenticated. The one implementation, <c>MlKemEnvelopedCms</c> (ML-KEM recipient,
    /// RFC 9629), exists only in the net11.0 build of the library and is experimental (diagnostic <c>SYSLIB5006</c>);
    /// read its remarks on platforms and on what a modified envelope does before you use it.
    /// </para>
    /// </summary>
    public interface ICmsEnvelope
    {
        /// <summary>
        /// Encrypts data to the recipient's certificate and returns DER-encoded CMS EnvelopedData.
        /// </summary>
        byte[] Encrypt(X509Certificate2 recipientCertificate, byte[] data);

        /// <summary>
        /// Decrypts DER-encoded CMS EnvelopedData using a certificate with an associated private key.
        /// An implementation must use the private key of this certificate only, and must raise
        /// <see cref="System.Security.Cryptography.CryptographicException"/> for an envelope that is not for it.
        /// </summary>
        byte[] Decrypt(byte[] envelopedCms, X509Certificate2 recipientCertificateWithPrivateKey);
    }
}
