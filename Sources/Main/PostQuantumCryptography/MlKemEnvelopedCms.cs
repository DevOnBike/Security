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
    /// <para>
    /// SECURITY NOTE: EnvelopedData gives confidentiality only. <see cref="Encrypt"/> encrypts the content with
    /// AES-256-CBC (the algorithm <see cref="EnvelopedCms"/> uses by default, set here explicitly so that a change
    /// of the runtime default cannot change the format), which is not authenticated: a modified envelope is not
    /// reliably detected and may decrypt to altered data. <see cref="Decrypt"/> accepts whatever content
    /// encryption algorithm the envelope names and the runtime supports; it does not require AES-256-CBC. Sign the content, or the envelope, when the receiver
    /// must know that it was not changed, and do not tell a sender why a decryption failed.
    /// </para>
    /// <para>
    /// <see cref="Decrypt"/> uses the ML-KEM private key of the certificate it is given, and no other key: since 11.3.0 it
    /// selects the ML-KEM recipient of the envelope that names this certificate and decrypts that one. An envelope for
    /// another certificate, or with another kind of recipient (RSA key transport, key agreement), is refused with
    /// <see cref="CryptographicException"/>. The certificate stores of the user and of the machine are not searched.
    /// </para>
    /// </summary>
    [Experimental("SYSLIB5006")]
    public class MlKemEnvelopedCms : ICmsEnvelope
    {
        /// <summary>id-aes256-CBC (NIST), the content encryption algorithm of the envelope.</summary>
        internal const string ContentEncryptionOid = "2.16.840.1.101.3.4.1.42";

        /// <inheritdoc />
        public byte[] Encrypt(X509Certificate2 recipientCertificate, byte[] data)
        {
            var cms = new EnvelopedCms(new ContentInfo(data), new AlgorithmIdentifier(new Oid(ContentEncryptionOid)));
            var recipient = CmsRecipient.CreateForKeyEncapsulation(recipientCertificate, default);

            cms.Encrypt(recipient);

            return cms.Encode();
        }

        /// <inheritdoc />
        public byte[] Decrypt(byte[] envelopedCms, X509Certificate2 recipientCertificateWithPrivateKey)
        {
            ArgumentNullException.ThrowIfNull(envelopedCms);
            ArgumentNullException.ThrowIfNull(recipientCertificateWithPrivateKey);

            var cms = new EnvelopedCms();

            cms.Decode(envelopedCms);

            // Never EnvelopedCms.Decrypt() or Decrypt(X509Certificate2Collection): those also search the certificate stores
            // of the user and of the machine, so a sender could have any private key of the host used (its TLS key, for
            // example) only by naming that certificate as the recipient.
            var recipient = FindRecipient(cms.RecipientInfos, recipientCertificateWithPrivateKey)
                ?? throw new CryptographicException("The envelope has no ML-KEM recipient for the given certificate.");

            using var key = recipientCertificateWithPrivateKey.GetMLKemPrivateKey()
                ?? throw new CryptographicException("The given certificate has no ML-KEM private key.");

            cms.Decrypt(recipient, key);

            return cms.ContentInfo.Content;
        }

        /// <summary>The ML-KEM recipient of the envelope that names <paramref name="certificate"/>, or null.</summary>
        private static KemRecipientInfo? FindRecipient(RecipientInfoCollection recipients, X509Certificate2 certificate)
        {
            foreach (var recipient in recipients)
            {
                if (recipient is KemRecipientInfo kem && kem.RecipientIdentifier.MatchesCertificate(certificate))
                {
                    return kem;
                }
            }

            return null;
        }
    }
}
#endif
