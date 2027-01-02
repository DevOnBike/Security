using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// Writes CMS signed data part by part, with a genuine signature: for structures that no library makes (attributes in
    /// another order, an attribute twice, thousands of empty certificates).
    /// </summary>
    internal sealed class SignedDataForge(X509Certificate2 signer)
    {
        public const string DataOid = "1.2.840.113549.1.7.1";
        public const string SignedDataOid = "1.2.840.113549.1.7.2";
        public const string ContentTypeOid = "1.2.840.113549.1.9.3";
        public const string MessageDigestOid = "1.2.840.113549.1.9.4";
        public const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
        public const string RsaOid = "1.2.840.113549.1.1.1";

        private static readonly Asn1Tag Tag0 = new(TagClass.ContextSpecific, 0, isConstructed: true);
        private static readonly Asn1Tag Tag1 = new(TagClass.ContextSpecific, 1, isConstructed: true);

        public string DigestOid { get; init; } = Sha256Oid;

        public string SignatureOid { get; init; } = RsaOid;

        /// <summary>The encoded parameters of the signature algorithm; null when it has none.</summary>
        public byte[] SignatureParameters { get; init; } = [5, 0];

        /// <summary>The encoded signed attributes in the order in which the structure holds them; null for a signature over the content itself.</summary>
        public IReadOnlyList<byte[]> Attributes { get; init; }

        /// <summary>Sign the attributes in the order of the structure; without it in DER, which sorts them, as the standard says.</summary>
        public bool SignsTheOrderOfTheStructure { get; init; }

        /// <summary>Makes the signature value of the given bytes; RSA with PKCS #1 padding and SHA-256 when not set.</summary>
        public Func<byte[], byte[]> Sign { get; init; }

        /// <summary>Content that the structure carries itself, where a detached signature has none.</summary>
        public byte[] CarriedContent { get; init; }

        /// <summary>Encoded elements of the lists, after those that a signature needs.</summary>
        public IReadOnlyList<byte[]> MoreDigestAlgorithms { get; init; } = [];

        public IReadOnlyList<byte[]> MoreCertificates { get; init; } = [];

        public IReadOnlyList<byte[]> RevocationData { get; init; } = [];

        public IReadOnlyList<byte[]> MoreSigners { get; init; } = [];

        public IReadOnlyList<byte[]> UnsignedAttributes { get; init; } = [];

        /// <summary>One encoded attribute with these encoded values.</summary>
        public static byte[] Attribute(string oid, params byte[][] values)
        {
            var writer = new AsnWriter(AsnEncodingRules.BER);

            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);

                using (writer.PushSetOf())
                {
                    WriteAll(writer, values);
                }
            }

            return writer.Encode();
        }

        public static byte[] ContentTypeAttribute()
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);

            writer.WriteObjectIdentifier(DataOid);

            return Attribute(ContentTypeOid, writer.Encode());
        }

        public static byte[] DigestAttribute(params byte[][] digests) => Attribute(MessageDigestOid, [.. digests.Select(x => (byte[])[4, (byte)x.Length, .. x])]);

        /// <summary>The structure for a detached signature over <paramref name="content"/>.</summary>
        public byte[] Create(byte[] content)
        {
            var signature = (Sign ?? SignWithRsa)(Attributes is null ? content : SignedBytes());
            var writer = new AsnWriter(AsnEncodingRules.BER); // BER, because DER sorts each SET OF

            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(SignedDataOid);

                using (writer.PushSequence(Tag0))
                using (writer.PushSequence())
                {
                    writer.WriteInteger(1);

                    using (writer.PushSetOf())
                    {
                        WriteAlgorithm(writer, DigestOid, null);
                        WriteAll(writer, MoreDigestAlgorithms);
                    }

                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier(DataOid);

                        if (CarriedContent is not null)
                        {
                            using (writer.PushSequence(Tag0))
                            {
                                writer.WriteOctetString(CarriedContent);
                            }
                        }
                    }

                    using (writer.PushSetOf(Tag0))
                    {
                        writer.WriteEncodedValue(signer.RawData);
                        WriteAll(writer, MoreCertificates);
                    }

                    if (RevocationData.Count > 0)
                    {
                        using (writer.PushSetOf(Tag1))
                        {
                            WriteAll(writer, RevocationData);
                        }
                    }

                    using (writer.PushSetOf())
                    {
                        WriteSigner(writer, signature);
                        WriteAll(writer, MoreSigners);
                    }
                }
            }

            return writer.Encode();
        }

        private void WriteSigner(AsnWriter writer, byte[] signature)
        {
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);

                using (writer.PushSequence())
                {
                    writer.WriteEncodedValue(signer.IssuerName.RawData);
                    writer.WriteInteger(signer.SerialNumberBytes.Span);
                }

                WriteAlgorithm(writer, DigestOid, null);

                if (Attributes is not null)
                {
                    using (writer.PushSetOf(Tag0))
                    {
                        WriteAll(writer, Attributes);
                    }
                }

                WriteAlgorithm(writer, SignatureOid, SignatureParameters);
                writer.WriteOctetString(signature);

                if (UnsignedAttributes.Count > 0)
                {
                    using (writer.PushSetOf(Tag1))
                    {
                        WriteAll(writer, UnsignedAttributes);
                    }
                }
            }
        }

        private byte[] SignedBytes()
        {
            var writer = new AsnWriter(SignsTheOrderOfTheStructure ? AsnEncodingRules.BER : AsnEncodingRules.DER);

            using (writer.PushSetOf())
            {
                WriteAll(writer, Attributes);
            }

            return writer.Encode();
        }

        private byte[] SignWithRsa(byte[] data)
        {
            using var key = signer.GetRSAPrivateKey()!;

            return key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }

        private static void WriteAlgorithm(AsnWriter writer, string oid, byte[] parameters)
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);

                if (parameters is not null)
                {
                    writer.WriteEncodedValue(parameters);
                }
            }
        }

        private static void WriteAll(AsnWriter writer, IEnumerable<byte[]> encoded)
        {
            foreach (var value in encoded)
            {
                writer.WriteEncodedValue(value);
            }
        }
    }
}
