namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>Bounds applied while reading a PFX file, which may come from an untrusted party.</summary>
    internal static class PfxLimits
    {
        /// <summary>The length of the file. A file with a key and its chain has some kilobytes.</summary>
        public const int MaxFileLength = 1024 * 1024;

        /// <summary>
        /// The iteration count of one key derivation: the one that NSS writes (Firefox, Thunderbird, <c>pk12util</c>). OpenSSL and
        /// Windows write 2,000 to 2,048, <c>keytool</c> 10,000, and the loader of .NET refuses more than 300,000 by default.
        /// </summary>
        public const int MaxIterations = 600_000;

        /// <summary>
        /// Rounds of all key derivations of one file: the iteration count times the number of hash blocks of the key. The count
        /// is in the file, for the MAC and for each encrypted part of it. A file of NSS with AES needs 1,800,000.
        /// </summary>
        public const int MaxTotalRounds = 2_000_000;

        /// <summary>
        /// The password in UTF-8. The derivation of PKCS #12 hashes the whole password for each key, and
        /// <see cref="MaxTotalRounds"/> does not count that.
        /// </summary>
        public const int MaxPasswordLength = 1024;

        /// <summary>The length of a salt. Programs write 8 to 32 bytes.</summary>
        public const int MaxSaltLength = 1024;

        /// <summary>Parts of a file (<c>AuthenticatedSafe</c>). Programs write one or two.</summary>
        public const int MaxParts = 64;

        /// <summary>Certificates of a file (the default of <c>Pkcs12LoaderLimits</c> of .NET).</summary>
        public const int MaxCertificates = 200;
    }
}
