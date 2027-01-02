using System.Buffers;
using System.Diagnostics;
using System.Security.Cryptography;

namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>
    /// Holds any number of secrets with one protected region of memory. Each secret is encrypted
    /// (<see cref="SealedSecret"/>) and lies on the ordinary heap; the only key that is not encrypted is the pre-key
    /// of the vault, 16 KB of random bytes in one <see cref="ProtectedSecret"/>. So the limit of the system on locked
    /// memory, which gives a lock to some tens of <see cref="ProtectedSecret"/> objects, does not limit the number
    /// of secrets: the vault has one protected region of 16 KB, whatever the number of secrets.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The model is the key shielding of OpenSSH (a pre-key of 16 KB, hashed to a cipher key at each use), with two
    /// differences: one pre-key serves all secrets of the vault and lies in pages that have no access between two
    /// uses, and the encryption is authenticated, so a damaged record is an error and never a wrong key. Each
    /// secret has its own random salt of 32 bytes. HKDF with SHA-512 over the whole pre-key and that salt gives an
    /// AES-256-GCM key and nonce that encrypt this one secret and nothing else.
    /// </para>
    /// <para>
    /// What a copy of the memory holds. Between two uses: the encrypted records, and the pre-key unless
    /// <see cref="Protection"/> has <see cref="SecretProtection.NoAccessAtRest"/> (measured with a full dump on
    /// Windows and Linux). The swap space or the page file: the records, and the pre-key unless
    /// <see cref="Protection"/> has <see cref="SecretProtection.LockedInMemory"/>. On Windows and macOS the pre-key
    /// has one of the two and never both, and the default is no access at rest, so there the pre-key of a default
    /// vault has no memory lock. During a use, for some tens of microseconds: the pre-key in readable pages, the derived key
    /// and the secret in buffers that never move and are wiped after the use. A copy of the memory that is made in
    /// that window and holds the pre-key opens every secret of the vault, not only the one in use. The pages of
    /// the pre-key are open while a reader of any secret of the vault derives its key, so a vault that is used at a
    /// high rate is in that window for a large part of the time.
    /// </para>
    /// <para>
    /// What this does not do. Code in the process asks for a secret like every other caller. The pre-key exists
    /// only in this process: a record is not a format, cannot be stored and cannot be read by another process or
    /// after a restart. The vault does not change its pre-key while it lives. Where <see cref="Protection"/> is
    /// <see cref="SecretProtection.None"/> the pre-key is in an ordinary array that never moves, and a dump holds
    /// it together with the records; pass <see cref="ProtectedSecretOptions.Required"/> to refuse that. The record
    /// of a disposed <see cref="SealedSecret"/> is not wiped: until the vault is disposed or the memory is used
    /// again, whoever has the pre-key and a copy of the memory opens it.
    /// </para>
    /// <para>
    /// One use reads 16 KB through SHA-512 and changes the protection of the pre-key pages twice (measured: about
    /// 17 microseconds on Linux and 24 on Windows for a key of 32 bytes). It is for keys that are used some
    /// thousand times per second or less; a key that is read at a higher rate belongs in a
    /// <see cref="ProtectedSecret"/> of its own. The class is safe for use from several threads. Dispose the vault
    /// last: a sealed secret of a disposed vault cannot be read.
    /// </para>
    /// </remarks>
    [DebuggerDisplay("Protection = {Protection}")]
    public sealed class SecretVault : IDisposable
    {
        /// <summary>
        /// The length of the pre-key: 16 384 bytes, the value of OpenSSH. It is fixed; a caller does not choose it.
        /// An attack that reads memory bit by bit with errors must read all of it, and each wrong bit adds work.
        /// </summary>
        public const int PreKeySizeInBytes = 16 * 1024;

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

        private readonly ProtectedSecret _preKey;
        private bool _disposed;

        // Internal for the tests, which give a pre-key that they know.
        internal SecretVault(ProtectedSecret preKey)
        {
            _preKey = preKey;
        }

        /// <summary>
        /// The longest secret that the vault takes: the longest array of the runtime less the 48 bytes that a
        /// record adds.
        /// </summary>
        public static int MaxSecretLength => Array.MaxLength - OverheadInBytes;

        /// <summary>What the system gave for the pre-key. The records need no protection of the system.</summary>
        public SecretProtection Protection => _preKey.Protection;

        /// <summary>
        /// Makes a vault with a new random pre-key.
        /// </summary>
        /// <param name="options">
        /// The options of the <see cref="ProtectedSecret"/> that holds the pre-key. <c>null</c> is the default: no
        /// access between two uses, and nothing required.
        /// </param>
        /// <exception cref="InvalidOperationException">The system did not give a protection that the options require.</exception>
        /// <exception cref="PlatformNotSupportedException">The platform has no AES-GCM.</exception>
        public static SecretVault Create(ProtectedSecretOptions? options = null)
        {
            if (!AesGcm.IsSupported)
            {
                throw new PlatformNotSupportedException("This platform has no AES-GCM, which the vault encrypts its secrets with.");
            }

            return new SecretVault(ProtectedSecret.CreateRandom(PreKeySizeInBytes, options));
        }

        /// <summary>
        /// Encrypts a copy of the secret. The bytes of the caller are not changed and not wiped: wipe them when
        /// the call returns, or use the overload with a delegate, which never has the secret outside a wiped buffer.
        /// </summary>
        /// <exception cref="ArgumentException">The secret is empty or longer than <see cref="MaxSecretLength"/>.</exception>
        /// <exception cref="ObjectDisposedException">The vault is disposed.</exception>
        /// <exception cref="InvalidOperationException">The system refused to open the pages of the pre-key.</exception>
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
        /// <exception cref="InvalidOperationException">The system refused to open the pages of the pre-key.</exception>
        public SealedSecret Seal<TState>(int length, TState state, SpanAction<byte, TState> initializer)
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
        /// <exception cref="ArgumentOutOfRangeException">The length is below 1 or above <see cref="MaxSecretLength"/>.</exception>
        /// <exception cref="ObjectDisposedException">The vault is disposed.</exception>
        /// <exception cref="InvalidOperationException">The system refused to open the pages of the pre-key.</exception>
        public SealedSecret SealRandom(int length)
        {
            return Seal(length, 0, static (bytes, _) => RandomNumberGenerator.Fill(bytes));
        }

        /// <summary>
        /// Wipes the pre-key and gives its pages back. After it no sealed secret of this vault can be read.
        /// </summary>
        public void Dispose()
        {
            Volatile.Write(ref _disposed, true);
            _preKey.Dispose(); // a derivation that reads the pre-key now ends first: the release waits for its reader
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

                throw new CryptographicException("The sealed secret, or the pre-key of its vault, is damaged.", e);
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
        // and the nonce encrypt one message. Only the extract step reads the pre-key, so its pages are open for one
        // pass of SHA-512 over 16 KB and no longer. Do not join the two steps into HKDF.DeriveKey: on Windows that
        // call gives its input to the system as one key, and the system refuses 16 KB (error 0xC100000D with
        // .NET 11.0.1, measured on 2027-01-02; .NET 10.0.16 took it).
        private void Derive(byte[] record, byte[] derived)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed), this);

            _preKey.Expose(
                (record, derived),
                static (preKey, buffers) => HKDF.Extract(
                    HashAlgorithmName.SHA512,
                    preKey,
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
