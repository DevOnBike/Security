namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>Object identifiers of PKCS #12 (RFC 7292), PKCS #5 (RFC 8018) and the algorithms that PFX files use.</summary>
    internal static class PfxOids
    {
        // content types
        public const string Data = "1.2.840.113549.1.7.1";
        public const string EncryptedData = "1.2.840.113549.1.7.6";

        // bags
        public const string KeyBag = "1.2.840.113549.1.12.10.1.1";
        public const string ShroudedKeyBag = "1.2.840.113549.1.12.10.1.2";
        public const string CertificateBag = "1.2.840.113549.1.12.10.1.3";
        public const string SafeContentsBag = "1.2.840.113549.1.12.10.1.6";
        public const string X509Certificate = "1.2.840.113549.1.9.22.1";
        public const string LocalKeyId = "1.2.840.113549.1.9.21";

        // encryption: PBES2, and the older schemes of PKCS #12 with SHA-1
        public const string Pbes2 = "1.2.840.113549.1.5.13";
        public const string Pbkdf2 = "1.2.840.113549.1.5.12";
        public const string TripleDesWithSha1 = "1.2.840.113549.1.12.1.3";
        public const string Rc2With128BitsAndSha1 = "1.2.840.113549.1.12.1.5";
        public const string Rc2With40BitsAndSha1 = "1.2.840.113549.1.12.1.6";
        public const string Aes128Cbc = "2.16.840.1.101.3.4.1.2";
        public const string Aes192Cbc = "2.16.840.1.101.3.4.1.22";
        public const string Aes256Cbc = "2.16.840.1.101.3.4.1.42";

        // the pseudo-random function of PBKDF2
        public const string HmacWithSha1 = "1.2.840.113549.2.7";
        public const string HmacWithSha256 = "1.2.840.113549.2.9";
        public const string HmacWithSha384 = "1.2.840.113549.2.10";
        public const string HmacWithSha512 = "1.2.840.113549.2.11";

        // the hash of the MAC
        public const string Sha1 = "1.3.14.3.2.26";
        public const string Sha256 = "2.16.840.1.101.3.4.2.1";
        public const string Sha384 = "2.16.840.1.101.3.4.2.2";
        public const string Sha512 = "2.16.840.1.101.3.4.2.3";

        // private keys whose public part is in the key itself
        public const string Rsa = "1.2.840.113549.1.1.1";
        public const string RsaPss = "1.2.840.113549.1.1.10";
        public const string EllipticCurve = "1.2.840.10045.2.1";
    }
}
