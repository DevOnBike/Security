using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// CMS signed attributes shared by every <see cref="Abstractions.IPdfSigner"/> implementation,
    /// so that the Microsoft and Bouncy Castle signers emit the same attribute set.
    /// </summary>
    internal static class PdfSigningAttributes
    {
        /// <summary>id-aa-signingCertificateV2 (RFC 5035), required by PAdES baseline signatures.</summary>
        public const string SigningCertificateV2Oid = "1.2.840.113549.1.9.16.2.47";

        public const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
        public const string Sha384Oid = "2.16.840.1.101.3.4.2.2";
        public const string Sha512Oid = "2.16.840.1.101.3.4.2.3";

        public static string GetDigestOid(HashAlgorithmName algorithm)
        {
            if (algorithm == HashAlgorithmName.SHA256)
            {
                return Sha256Oid;
            }

            if (algorithm == HashAlgorithmName.SHA384)
            {
                return Sha384Oid;
            }

            if (algorithm == HashAlgorithmName.SHA512)
            {
                return Sha512Oid;
            }

            throw new ArgumentException("Only SHA-256, SHA-384 and SHA-512 are supported.", nameof(algorithm));
        }

        public static byte[] Hash(HashAlgorithmName algorithm, byte[] data)
        {
            if (algorithm == HashAlgorithmName.SHA256)
            {
                return SHA256.HashData(data);
            }

            if (algorithm == HashAlgorithmName.SHA384)
            {
                return SHA384.HashData(data);
            }

            if (algorithm == HashAlgorithmName.SHA512)
            {
                return SHA512.HashData(data);
            }

            throw new ArgumentException("Only SHA-256, SHA-384 and SHA-512 are supported.", nameof(algorithm));
        }

        /// <summary>
        /// DER encoding of <c>SigningCertificateV2</c> binding the signature to <paramref name="certificate"/>
        /// (ESSCertIDv2 with certificate hash and issuer/serial).
        /// </summary>
        public static byte[] EncodeSigningCertificateV2(X509Certificate2 certificate, HashAlgorithmName algorithm)
        {
            var digestOid = GetDigestOid(algorithm);
            var certificateHash = certificate.GetCertHash(algorithm);

            var writer = new AsnWriter(AsnEncodingRules.DER);

            writer.PushSequence(); // SigningCertificateV2
            writer.PushSequence(); // certs
            writer.PushSequence(); // ESSCertIDv2

            if (digestOid != Sha256Oid) // SHA-256 is the DEFAULT and must be omitted in DER
            {
                writer.PushSequence();
                writer.WriteObjectIdentifier(digestOid);
                writer.PopSequence();
            }

            writer.WriteOctetString(certificateHash);

            writer.PushSequence(); // IssuerSerial
            writer.PushSequence(); // GeneralNames

            var directoryName = new Asn1Tag(TagClass.ContextSpecific, 4, isConstructed: true);

            writer.PushSequence(directoryName);
            writer.WriteEncodedValue(certificate.IssuerName.RawData);
            writer.PopSequence(directoryName);

            writer.PopSequence(); // GeneralNames
            writer.WriteIntegerUnsigned(certificate.SerialNumberBytes.Span);
            writer.PopSequence(); // IssuerSerial

            writer.PopSequence(); // ESSCertIDv2
            writer.PopSequence(); // certs
            writer.PopSequence(); // SigningCertificateV2

            return writer.Encode();
        }
    }
}
