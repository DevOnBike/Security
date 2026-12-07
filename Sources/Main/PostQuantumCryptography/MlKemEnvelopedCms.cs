#if NET11_0_OR_GREATER
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// CMS EnvelopedData with an ML-KEM recipient (RFC 9629 KEMRecipientInfo),
    /// using the built-in <see cref="EnvelopedCms"/> (experimental, SYSLIB5006).
    /// The recipient certificate must carry an ML-KEM public key; decryption needs
    /// the certificate paired with its ML-KEM private key
    /// (<c>X509Certificate2.CopyWithPrivateKey(MLKem)</c>).
    /// NOTE: the .NET CMS KEM recipient path is currently supported on non-Windows
    /// platforms only (OpenSSL 3.5+); on Windows it throws.
    /// </summary>
    [Experimental("SYSLIB5006")]
    public class MlKemEnvelopedCms : ICmsEnvelope
    {
        /// <inheritdoc />
        public byte[] Encrypt(X509Certificate2 recipientCertificate, byte[] data)
        {
            var cms = new EnvelopedCms(new ContentInfo(data));
            var recipient = CmsRecipient.CreateForKeyEncapsulation(recipientCertificate, default);

            cms.Encrypt(recipient);

            return cms.Encode();
        }

        /// <inheritdoc />
        public byte[] Decrypt(byte[] envelopedCms, X509Certificate2 recipientCertificateWithPrivateKey)
        {
            var cms = new EnvelopedCms();

            cms.Decode(envelopedCms);
            cms.Decrypt(new X509Certificate2Collection(recipientCertificateWithPrivateKey));

            return cms.ContentInfo.Content;
        }
    }
}
#endif
