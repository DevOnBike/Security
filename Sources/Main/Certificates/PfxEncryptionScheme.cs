using System.Formats.Asn1;
using System.Security.Cryptography;
using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>How one part of a PFX file is encrypted, as its <c>AlgorithmIdentifier</c> says.</summary>
    internal sealed class PfxEncryptionScheme
    {
        private PfxEncryptionScheme(PfxCipher cipher, int keyLength, HashAlgorithmName hash, byte[] salt, int iterations, byte[]? initializationVector)
        {
            Cipher = cipher;
            KeyLength = keyLength;
            Hash = hash;
            Salt = salt;
            Iterations = iterations;
            InitializationVector = initializationVector;
        }

        public PfxCipher Cipher { get; }

        public int BlockLength => Cipher == PfxCipher.Aes ? 16 : 8;

        public int KeyLength { get; }

        /// <summary>The hash of the key derivation.</summary>
        public HashAlgorithmName Hash { get; }

        public byte[] Salt { get; }

        public int Iterations { get; }

        /// <summary>The initialization vector of PBES2. Null for the older schemes, which derive it from the password.</summary>
        public byte[]? InitializationVector { get; }

        public static PfxEncryptionScheme Read(AsnReader algorithm)
        {
            var oid = algorithm.ReadObjectIdentifier();

            return oid switch
            {
                PfxOids.Pbes2 => ReadPbes2(algorithm.ReadSequence()),
                PfxOids.TripleDesWithSha1 => ReadOlder(algorithm.ReadSequence(), PfxCipher.TripleDes, 24),
                PfxOids.Rc2With128BitsAndSha1 => ReadOlder(algorithm.ReadSequence(), PfxCipher.Rc2, 16),
                PfxOids.Rc2With40BitsAndSha1 => ReadOlder(algorithm.ReadSequence(), PfxCipher.Rc2, 5),
                _ => throw UnsupportedAlgorithmException.PfxEncryption(oid)
            };
        }

        /// <summary>The hash under its identifier, as the MAC of the file names it.</summary>
        public static HashAlgorithmName ReadHash(string oid)
        {
            return oid switch
            {
                PfxOids.Sha1 => HashAlgorithmName.SHA1,
                PfxOids.Sha256 => HashAlgorithmName.SHA256,
                PfxOids.Sha384 => HashAlgorithmName.SHA384,
                PfxOids.Sha512 => HashAlgorithmName.SHA512,
                _ => throw UnsupportedAlgorithmException.PfxHash(oid)
            };
        }

        /// <summary>The length of a hash in bytes.</summary>
        public static int HashLength(HashAlgorithmName hash)
        {
            return hash.Name switch
            {
                nameof(HashAlgorithmName.SHA1) => 20,
                nameof(HashAlgorithmName.SHA256) => 32,
                nameof(HashAlgorithmName.SHA384) => 48,
                _ => 64
            };
        }

        /// <summary>A salt, whose length is a claim of the file.</summary>
        public static byte[] ReadSalt(AsnReader reader)
        {
            InvalidPfxException.ThrowIfSaltIsTooLong(reader.PeekContentBytes().Length > PfxLimits.MaxSaltLength);

            return reader.ReadOctetString();
        }

        /// <summary>An iteration count. A number that does not fit becomes 0, which the budget refuses.</summary>
        public static int ReadIterations(AsnReader reader)
        {
            return reader.TryReadInt32(out var iterations) ? iterations : 0;
        }

        // pkcs-12PbeParams ::= SEQUENCE { salt OCTET STRING, iterations INTEGER }
        private static PfxEncryptionScheme ReadOlder(AsnReader parameters, PfxCipher cipher, int keyLength)
        {
            return new PfxEncryptionScheme(cipher, keyLength, HashAlgorithmName.SHA1, ReadSalt(parameters), ReadIterations(parameters), null);
        }

        // PBES2-params ::= SEQUENCE { keyDerivationFunc AlgorithmIdentifier, encryptionScheme AlgorithmIdentifier }
        private static PfxEncryptionScheme ReadPbes2(AsnReader parameters)
        {
            var derivation = parameters.ReadSequence();
            var encryption = parameters.ReadSequence();
            var derivationOid = derivation.ReadObjectIdentifier();

            if (derivationOid != PfxOids.Pbkdf2)
            {
                throw UnsupportedAlgorithmException.PfxEncryption(derivationOid);
            }

            var encryptionOid = encryption.ReadObjectIdentifier();

            var keyLength = encryptionOid switch
            {
                PfxOids.Aes128Cbc => 16,
                PfxOids.Aes192Cbc => 24,
                PfxOids.Aes256Cbc => 32,
                _ => throw UnsupportedAlgorithmException.PfxEncryption(encryptionOid)
            };

            // PBKDF2-params ::= SEQUENCE { salt, iterationCount, keyLength INTEGER OPTIONAL, prf DEFAULT hmacWithSHA1 }
            var pbkdf2 = derivation.ReadSequence();
            var salt = ReadSalt(pbkdf2);
            var iterations = ReadIterations(pbkdf2);

            if (pbkdf2.HasData && pbkdf2.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
            {
                InvalidPfxException.ThrowIfDamaged(!pbkdf2.TryReadInt32(out var stated) || stated != keyLength);
            }

            var hash = pbkdf2.HasData ? ReadPseudoRandomFunction(pbkdf2.ReadSequence().ReadObjectIdentifier()) : HashAlgorithmName.SHA1;
            var vector = encryption.ReadOctetString();

            InvalidPfxException.ThrowIfDamaged(vector.Length != 16);

            return new PfxEncryptionScheme(PfxCipher.Aes, keyLength, hash, salt, iterations, vector);
        }

        private static HashAlgorithmName ReadPseudoRandomFunction(string oid)
        {
            return oid switch
            {
                PfxOids.HmacWithSha1 => HashAlgorithmName.SHA1,
                PfxOids.HmacWithSha256 => HashAlgorithmName.SHA256,
                PfxOids.HmacWithSha384 => HashAlgorithmName.SHA384,
                PfxOids.HmacWithSha512 => HashAlgorithmName.SHA512,
                _ => throw UnsupportedAlgorithmException.PfxHash(oid)
            };
        }
    }
}
