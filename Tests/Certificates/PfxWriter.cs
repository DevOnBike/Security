using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using DevOnBike.Heimdall.Certificates;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace DevOnBike.Security.Tests.Certificates
{
    /// <summary>
    /// Writes a PFX file piece by piece, also a file that no program writes. Its MAC is right, so a reader goes on to the part
    /// that is wrong: the sender of a hostile file knows its password.
    /// </summary>
    internal static class PfxWriter
    {
        public const string Password = "hostile";

        private static readonly byte[] Salt = [1, 2, 3, 4, 5, 6, 7, 8];
        private static readonly Asn1Tag Explicit = new(TagClass.ContextSpecific, 0);

        /// <summary>The whole file around <paramref name="safe"/>. A null password is "no password at all".</summary>
        public static byte[] File(byte[] safe, string password = Password, long statedIterations = 1, int saltLength = 8, int version = 3, string contentType = PfxOids.Data, bool withMac = true)
        {
            var salt = new byte[saltLength];
            var characters = password is null ? [] : Encoding.BigEndianUnicode.GetBytes(password + "\0");
            var generator = new Pkcs12ParametersGenerator(new Sha256Digest());

            generator.Init(characters, salt, (int)Math.Clamp(statedIterations, 1, 2000));

            var mac = HMACSHA256.HashData(((KeyParameter)generator.GenerateDerivedMacParameters(256)).GetKey(), safe);

            return Write(w =>
            {
                w.WriteInteger(version);

                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier(contentType);

                    using (w.PushSequence(Explicit))
                    {
                        w.WriteOctetString(safe);
                    }
                }

                if (!withMac)
                {
                    return;
                }

                using (w.PushSequence())
                {
                    using (w.PushSequence())
                    {
                        using (w.PushSequence())
                        {
                            w.WriteObjectIdentifier(PfxOids.Sha256);
                            w.WriteNull();
                        }

                        w.WriteOctetString(mac);
                    }

                    w.WriteOctetString(salt);
                    w.WriteInteger(statedIterations);
                }
            });
        }

        /// <summary>A structure with these encoded members: AuthenticatedSafe, SafeContents, and every other sequence.</summary>
        public static byte[] Sequence(params byte[][] members) => Write(w =>
        {
            foreach (var member in members)
            {
                w.WriteEncodedValue(member);
            }
        });

        /// <summary>A part that is not encrypted.</summary>
        public static byte[] Plain(params byte[][] bags) => Write(w =>
        {
            w.WriteObjectIdentifier(PfxOids.Data);

            using (w.PushSequence(Explicit))
            {
                w.WriteOctetString(Sequence(bags));
            }
        });

        /// <summary>A part that is encrypted with the password; the caller can give a false algorithm or a false ciphertext.</summary>
        public static byte[] Encrypted(byte[] algorithm, byte[] ciphertext, string contentType = PfxOids.EncryptedData) => Write(w =>
        {
            w.WriteObjectIdentifier(contentType);

            using (w.PushSequence(Explicit))
            using (w.PushSequence())
            {
                w.WriteInteger(0);

                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier(PfxOids.Data);
                    w.WriteEncodedValue(algorithm);
                    w.WriteOctetString(ciphertext, Explicit);
                }
            }
        });

        public static byte[] Certificate(byte[] certificate, byte[] id = null) => Bag(PfxOids.CertificateBag, id, w =>
        {
            w.WriteObjectIdentifier(PfxOids.X509Certificate);

            using (w.PushSequence(Explicit))
            {
                w.WriteOctetString(certificate);
            }
        });

        /// <summary>A key bag whose content is the members of <paramref name="pkcs8"/>, so a wrong structure is possible.</summary>
        public static byte[] PlainKey(byte[] pkcs8, byte[] id = null) => Bag(PfxOids.KeyBag, id, w =>
        {
            var members = new AsnReader(pkcs8, AsnEncodingRules.BER).ReadSequence();

            while (members.HasData)
            {
                w.WriteEncodedValue(members.ReadEncodedValue().Span);
            }
        });

        public static byte[] ShroudedKey(byte[] algorithm, byte[] ciphertext, byte[] id = null) => Bag(PfxOids.ShroudedKeyBag, id, w =>
        {
            w.WriteEncodedValue(algorithm);
            w.WriteOctetString(ciphertext);
        });

        /// <summary>PBES2 with PBKDF2 (HMAC-SHA-256) and AES-256-CBC.</summary>
        public static byte[] Pbes2(long iterations = 1, int saltLength = 8, int? keyLength = null, int vectorLength = 16, string hash = PfxOids.HmacWithSha256) => Write(w =>
        {
            w.WriteObjectIdentifier(PfxOids.Pbes2);

            using (w.PushSequence())
            {
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier(PfxOids.Pbkdf2);

                    using (w.PushSequence())
                    {
                        w.WriteOctetString(new byte[saltLength]);
                        w.WriteInteger(iterations);

                        if (keyLength is { } length)
                        {
                            w.WriteInteger(length);
                        }

                        using (w.PushSequence())
                        {
                            w.WriteObjectIdentifier(hash);
                            w.WriteNull();
                        }
                    }
                }

                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier(PfxOids.Aes256Cbc);
                    w.WriteOctetString(new byte[vectorLength]);
                }
            }
        });

        /// <summary>Encrypts for <see cref="Pbes2"/>. Without padding the plaintext must be whole blocks.</summary>
        public static byte[] EncryptPbes2(byte[] plaintext, int iterations = 1, PaddingMode padding = PaddingMode.PKCS7)
        {
            using var aes = Aes.Create();

            aes.Key = Rfc2898DeriveBytes.Pbkdf2(Password, new byte[8], iterations, HashAlgorithmName.SHA256, 32);

            return aes.EncryptCbc(plaintext, new byte[16], padding);
        }

        /// <summary>One of the older schemes of PKCS #12 (3DES or RC2 with SHA-1).</summary>
        public static byte[] Older(string oid, int iterations = 1) => Write(w =>
        {
            w.WriteObjectIdentifier(oid);

            using (w.PushSequence())
            {
                w.WriteOctetString(Salt);
                w.WriteInteger(iterations);
            }
        });

        /// <summary>Encrypts for <see cref="Older"/> with 3DES.</summary>
        public static byte[] EncryptOlder(byte[] plaintext, int iterations)
        {
            var generator = new Pkcs12ParametersGenerator(new Sha1Digest());

            generator.Init(Encoding.BigEndianUnicode.GetBytes(Password + "\0"), Salt, iterations);

            var parameters = (ParametersWithIV)generator.GenerateDerivedParameters("AES", 192, 64);
            using var cipher = TripleDES.Create();

            cipher.Key = ((KeyParameter)parameters.Parameters).GetKey();

            return cipher.EncryptCbc(plaintext, parameters.GetIV());
        }

        /// <summary>A bag that holds other bags.</summary>
        public static byte[] NestedContents(params byte[][] bags) => Write(w =>
        {
            w.WriteObjectIdentifier(PfxOids.SafeContentsBag);

            using (w.PushSequence(Explicit))
            {
                w.WriteEncodedValue(Sequence(bags));
            }
        });

        public static byte[] Write(Action<AsnWriter> content)
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);

            using (writer.PushSequence())
            {
                content(writer);
            }

            return writer.Encode();
        }

        private static byte[] Bag(string type, byte[] id, Action<AsnWriter> value) => Write(w =>
        {
            w.WriteObjectIdentifier(type);

            using (w.PushSequence(Explicit))
            using (w.PushSequence())
            {
                value(w);
            }

            if (id is null)
            {
                return;
            }

            using (w.PushSetOf())
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(PfxOids.LocalKeyId);

                using (w.PushSetOf())
                {
                    w.WriteOctetString(id);
                }
            }
        });
    }
}
