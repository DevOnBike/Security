using System.Buffers;
using System.Diagnostics;
using System.Security.Cryptography;

namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>
    /// Keeps any number of secrets in memory so that a dump of the process between two uses does not hold them. Each
    /// secret is encrypted (<see cref="SealedSecret"/>) and lies on the ordinary heap. The only key that is not
    /// encrypted is the master key of the vault, in memory pages without access between two uses.
    /// <code>
    /// using var vault = SecretVault.Create();          // once per application
    /// using SealedSecret key = vault.Seal(keyBytes);   // encrypts a copy; wipe keyBytes after it
    ///
    /// byte[] box = aes.Encrypt(key, data);             // a sealed secret is an ISecret
    ///
    /// using var open = key.Open();                     // or read the bytes
    /// byte[] tag = HMACSHA256.HashData(open.Span, message);
    /// </code>
    /// </summary>
    /// <remarks>
    /// <para>
    /// Make one vault for the application and dispose it last: a sealed secret of a disposed vault cannot be read. The
    /// class is safe for use from several threads.
    /// </para>
    /// <para>
    /// <b>How it works.</b> The master key is 16 KB of random bytes. Each secret has its own random salt of 32 bytes.
    /// HKDF with SHA-512 over the whole master key and that salt gives an AES-256-GCM key and nonce that encrypt this
    /// one secret and nothing else. The system locks or protects memory in pages, and it limits them: a vault needs
    /// one region of 16 KB, whatever the number of secrets. The model is the key shielding of OpenSSH, with one master
    /// key for all secrets and with authenticated encryption, so a damaged record is an error and never a wrong key.
    /// </para>
    /// <para>
    /// <b>What a copy of the memory holds.</b> Between two uses: the encrypted records, and not the master key
    /// (measured with a full dump on Windows and Linux). That is so for every vault of <see cref="Create"/> without
    /// options; a vault whose <see cref="Protection"/> has no <see cref="SecretProtection.NoAccessAtRest"/> leaves its
    /// master key in every dump. While a secret is sealed or opened, for some tens of microseconds: the master key in
    /// readable pages. A copy of the memory that is made in that window opens every secret of the vault, and a vault
    /// that is used at a high rate is in it for a large part of the time. From <see cref="SealedSecret.Open"/> to the
    /// <c>Dispose</c> of the read: that one secret, in a buffer that never moves and that <c>Dispose</c> wipes.
    /// </para>
    /// <para>
    /// Linux has two kinds of dump. The tools of .NET (<c>createdump</c>, <c>dotnet-dump</c>) leave out a page without
    /// access. A core dump that the kernel writes leaves out a page with the mark
    /// <see cref="SecretProtection.ExcludedFromCoreDump"/>. The vault asks for the mark, and <see cref="Protection"/>
    /// says whether the kernel accepted it.
    /// </para>
    /// <para>
    /// <b>The page file and the swap space</b> can hold the records, and the master key unless <see cref="Protection"/>
    /// has <see cref="SecretProtection.LockedInMemory"/>. On Windows and macOS the master key has no access at rest (the
    /// default) or a memory lock, never both; <see cref="SecretVaultOptions.Required"/> chooses.
    /// </para>
    /// <para>
    /// <b>What this does not do.</b> Code in the process asks for a secret like every other caller. A debugger and a
    /// process that may read the memory of this one are not stopped. The copies of a secret that existed before
    /// <c>Seal</c> are the caller's to wipe, and a <see cref="string"/> cannot be wiped. The master key exists only in
    /// this process: a sealed secret cannot be stored, and nobody can read it after a restart. The record of a disposed
    /// <see cref="SealedSecret"/> is not wiped: until the vault is disposed or the memory is used again, whoever has the
    /// master key and a copy of the memory opens it.
    /// </para>
    /// <para>
    /// <b>The cost.</b> One use took about 17 microseconds on Linux and 29 on Windows for a key of 32 bytes (measured).
    /// It is for secrets that are used some thousand times per second or less.
    /// </para>
    /// </remarks>
    [DebuggerDisplay("{DebuggerDisplay,nq}")]
    public sealed class SecretVault : IDisposable
    {
        /// <summary>
        /// The length of the master key: 16 384 bytes, the value of OpenSSH. It is fixed; a caller does not choose it.
        /// An attack that reads memory bit by bit with errors must read all of it, and each wrong bit adds work.
        /// </summary>
        internal const int MasterKeySizeInBytes = 16 * 1024;

        internal const int SaltSizeInBytes = 32;
        internal const int TagSizeInBytes = 16;

        /// <summary>The bytes that a record has more than its secret: the salt and the authentication tag.</summary>
        internal const int OverheadInBytes = SaltSizeInBytes + TagSizeInBytes;

        private const int PseudorandomKeySizeInBytes = 64; // SHA-512
        private const int CipherKeySizeInBytes = 32;
        private const int NonceSizeInBytes = 12;
        // The expand step is asked for one whole block of SHA-512, so that no implementation needs a buffer of its
        // own for a part of a block; the first 44 bytes are used.
        private const int DerivedSizeInBytes = PseudorandomKeySizeInBytes + PseudorandomKeySizeInBytes;

        // The label of the derivation. A change of it, of the hash or of the layout of a record changes nothing for
        // stored data, because no record outlives its process.
        private static readonly byte[] DerivationInfo = "DevOnBike.Heimdall.SecretVault.v1"u8.ToArray();

        private readonly ProtectedSecret _masterKey;
        private bool _disposed;

        // Internal for the tests, which give a master key that they know.
        internal SecretVault(ProtectedSecret masterKey)
        {
            _masterKey = masterKey;
        }

        /// <summary>
        /// The longest secret that the vault takes: the longest array of the runtime less the 48 bytes that a
        /// record adds.
        /// </summary>
        internal static int MaxSecretLength => Array.MaxLength - OverheadInBytes;

        /// <summary>
        /// What the system gave to the master key. The encrypted secrets need no protection of the system. It is the
        /// state of this moment: when the system refuses to close the pages after a use, the value loses
        /// <see cref="SecretProtection.NoAccessAtRest"/> until a later use closes them.
        /// </summary>
        public SecretProtection Protection => _masterKey.Protection;

        private string DebuggerDisplay => $"Protection = {Protection}"; // never a secret

        /// <summary>Makes a vault with a new random master key.</summary>
        /// <param name="options">
        /// What the vault requires of the system. <c>null</c> is the default: the vault refuses a system that cannot
        /// keep its master key out of a dump between two uses.
        /// </param>
        /// <exception cref="InvalidOperationException">The system did not give a protection that the options require.</exception>
        /// <exception cref="PlatformNotSupportedException">The platform has no AES-GCM.</exception>
        public static SecretVault Create(SecretVaultOptions? options = null)
        {
            options ??= SecretVaultOptions.Default;

            return CreateWith(options.ForTheMasterKey(SecretPages.KeepsItsLockWithoutAccess));
        }

        // Internal for the tests, which also want the forms of the pages that no option of a vault gives.
        internal static SecretVault CreateWith(ProtectedSecretOptions options)
        {
            if (!AesGcm.IsSupported)
            {
                throw new PlatformNotSupportedException("This platform has no AES-GCM, which the vault encrypts its secrets with.");
            }

            return new SecretVault(ProtectedSecret.CreateRandom(MasterKeySizeInBytes, options));
        }

        /// <summary>
        /// Encrypts a copy of the secret. The bytes of the caller are not changed and not wiped: wipe them when
        /// the call returns (<see cref="CryptographicOperations.ZeroMemory"/>), or read the secret from its source into
        /// a <see cref="SafeByteArray"/>, which its <c>using</c> wipes.
        /// </summary>
        /// <exception cref="ArgumentException">The secret is empty, or so long that no array holds it with its 48 bytes of salt and tag.</exception>
        /// <exception cref="ObjectDisposedException">The vault is disposed.</exception>
        /// <exception cref="InvalidOperationException">The system refused to open the pages of the master key.</exception>
        public SealedSecret Seal(ReadOnlySpan<byte> secret)
        {
            if (secret.IsEmpty)
            {
                throw new ArgumentException("A secret has at least one byte.", nameof(secret));
            }

            if (!IsPossibleLength(secret.Length))
            {
                throw new ArgumentException("The secret is longer than a vault takes.", nameof(secret));
            }

            return new SealedSecret(this, Encrypt(secret), secret.Length);
        }

        /// <summary>
        /// Lets the delegate write the secret into a buffer that never moves, encrypts it and wipes the buffer,
        /// also when the delegate throws.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">The length is below 1 or above <see cref="MaxSecretLength"/>.</exception>
        /// <exception cref="ObjectDisposedException">The vault is disposed.</exception>
        /// <exception cref="InvalidOperationException">The system refused to open the pages of the master key.</exception>
        internal SealedSecret Seal<TState>(int length, TState state, SpanAction<byte, TState> initializer)
        {
            ArgumentNullException.ThrowIfNull(initializer);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);

            if (!IsPossibleLength(length))
            {
                throw new ArgumentOutOfRangeException(nameof(length), length, "The secret is longer than a vault takes.");
            }

            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed), this); // before the secret exists

            using var plain = SafeByteArray.Create(length);

            initializer(plain.Span, state);

            return new SealedSecret(this, Encrypt(plain.ReadOnlySpan), length);
        }

        /// <summary>Makes a random secret of the given length, for example a new symmetric key.</summary>
        /// <exception cref="ArgumentOutOfRangeException">The length is below 1, or so long that no array holds it with its 48 bytes of salt and tag.</exception>
        /// <exception cref="ObjectDisposedException">The vault is disposed.</exception>
        /// <exception cref="InvalidOperationException">The system refused to open the pages of the master key.</exception>
        public SealedSecret SealRandom(int length)
        {
            return Seal(length, 0, static (bytes, _) => RandomNumberGenerator.Fill(bytes));
        }

        /// <summary>
        /// Wipes the master key and gives its pages back. After it no sealed secret of this vault can be read.
        /// </summary>
        public void Dispose()
        {
            Volatile.Write(ref _disposed, true);
            _masterKey.Dispose(); // a derivation that reads the master key now ends first: the release waits for its reader
        }

        /// <summary>Decrypts a record into the destination, which has the length of the secret.</summary>
        internal void Open(byte[] record, Span<byte> destination)
        {
            using var derived = SafeByteArray.Create(DerivedSizeInBytes);

            Derive(record, derived);

            var material = derived.ReadOnlySpan.Slice(PseudorandomKeySizeInBytes);

            try
            {
                using var aes = new AesGcm(material.Slice(0, CipherKeySizeInBytes), TagSizeInBytes);

                aes.Decrypt(
                    material.Slice(CipherKeySizeInBytes, NonceSizeInBytes),
                    record.AsSpan(OverheadInBytes),
                    record.AsSpan(SaltSizeInBytes, TagSizeInBytes),
                    destination);
            }
            catch (CryptographicException e)
            {
                CryptographicOperations.ZeroMemory(destination);

                throw new CryptographicException("The sealed secret, or the master key of its vault, is damaged.", e);
            }
        }

        private static bool IsPossibleLength(int length)
        {
            return length <= MaxSecretLength;
        }

        // record = salt (32) || tag (16) || ciphertext
        private byte[] Encrypt(ReadOnlySpan<byte> plain)
        {
            var record = new byte[OverheadInBytes + plain.Length];

            RandomNumberGenerator.Fill(record.AsSpan(0, SaltSizeInBytes));

            using var derived = SafeByteArray.Create(DerivedSizeInBytes);

            Derive(record, derived);

            var material = derived.ReadOnlySpan.Slice(PseudorandomKeySizeInBytes);

            using var aes = new AesGcm(material.Slice(0, CipherKeySizeInBytes), TagSizeInBytes);

            aes.Encrypt(
                material.Slice(CipherKeySizeInBytes, NonceSizeInBytes),
                plain,
                record.AsSpan(OverheadInBytes),
                record.AsSpan(SaltSizeInBytes, TagSizeInBytes));

            return record;
        }

        // derived = pseudorandom key (64) || cipher key (32) || nonce (12) || 20 bytes that are not used. The salt is
        // random per record, so the key
        // and the nonce encrypt one message. Only the extract step reads the master key, so its pages are open for one
        // pass of SHA-512 over 16 KB and no longer. Do not join the two steps into HKDF.DeriveKey: on Windows that
        // call gives its input to the system as one key, and the system refuses 16 KB (error 0xC100000D with
        // .NET 11.0.1, measured on 2027-01-02; .NET 10.0.16 took it).
        private void Derive(byte[] record, byte[] derived)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed), this);

            _masterKey.Expose(
                (record, derived),
                static (masterKey, buffers) => HKDF.Extract(
                    HashAlgorithmName.SHA512,
                    masterKey,
                    buffers.record.AsSpan(0, SaltSizeInBytes),
                    buffers.derived.AsSpan(0, PseudorandomKeySizeInBytes)));

            HKDF.Expand(
                HashAlgorithmName.SHA512,
                derived.AsSpan(0, PseudorandomKeySizeInBytes),
                derived.AsSpan(PseudorandomKeySizeInBytes),
                DerivationInfo);
        }
    }
}
