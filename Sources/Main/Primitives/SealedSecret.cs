using System.Buffers;
using System.Diagnostics;
using Microsoft.AspNetCore.DataProtection;
namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>
    /// One secret of a <see cref="SecretVault"/>, encrypted in memory. Give it to a cipher of this library as its
    /// key (it is an <see cref="ISecret"/>), or read its bytes with <see cref="Open"/>. Make one with
    /// <see cref="SecretVault.Seal(ReadOnlySpan{byte})"/> or <see cref="SecretVault.SealRandom"/>.
    /// </summary>
    /// <remarks>
    /// Limits, and what a copy of the memory holds: see <see cref="SecretVault"/>. The object needs its vault for
    /// every use. <see cref="Dispose"/> lets the encrypted record go and does not wipe it: the record holds no
    /// readable secret, but until the vault is disposed or the memory is used again, whoever has the master key and a
    /// copy of the memory opens it. The class is safe for use from several threads.
    /// </remarks>
    [DebuggerDisplay("Length = {Length}")]
    public sealed class SealedSecret : ISecret
    {
        private readonly SecretVault _vault;
        private byte[]? _record;

        internal SealedSecret(SecretVault vault, byte[] record, int length)
        {
            _vault = vault;
            _record = record;
            Length = length;
        }

        /// <summary>The length of the secret in bytes. The record on the heap is 48 bytes longer.</summary>
        public int Length { get; }

        // Internal for the tests: the encrypted record, salt (32) || tag (16) || ciphertext.
        internal byte[]? Record => Volatile.Read(ref _record);

        /// <summary>
        /// Decrypts the secret, gives it to the reader and wipes it when the reader returns, also when the reader
        /// throws. Do not keep the span, and do not copy it to memory that is not wiped.
        /// </summary>
        /// <exception cref="ObjectDisposedException">The secret or its vault is disposed.</exception>
        /// <exception cref="System.Security.Cryptography.CryptographicException">The record or the master key is damaged.</exception>
        /// <exception cref="InvalidOperationException">The system refused to open the pages of the master key.</exception>
        internal TResult Expose<TState, TResult>(TState state, SecretReader<TState, TResult> reader)
        {
            ArgumentNullException.ThrowIfNull(reader);

            var record = LiveRecord();

            using var plain = SafeByteArray.Create(Length);

            _vault.Open(record, plain.Span);

            return reader(plain.ReadOnlySpan, state);
        }

        /// <summary>The same for a reader without a result.</summary>
        /// <exception cref="ObjectDisposedException">The secret or its vault is disposed.</exception>
        /// <exception cref="System.Security.Cryptography.CryptographicException">The record or the master key is damaged.</exception>
        /// <exception cref="InvalidOperationException">The system refused to open the pages of the master key.</exception>
        internal void Expose<TState>(TState state, ReadOnlySpanAction<byte, TState> reader)
        {
            ArgumentNullException.ThrowIfNull(reader);

            var record = LiveRecord();

            using var plain = SafeByteArray.Create(Length);

            _vault.Open(record, plain.Span);

            reader(plain.ReadOnlySpan, state);
        }

        /// <summary>
        /// Opens the secret for a read. Hold the result in a <c>using</c>: its <see cref="SecretAccess.Dispose"/> wipes
        /// the decrypted copy, and nothing else does.
        /// <code>
        /// using var open = key.Open();
        ///
        /// byte[] tag = HMACSHA256.HashData(open.Span, message);
        /// </code>
        /// </summary>
        /// <exception cref="ObjectDisposedException">The secret or its vault is disposed.</exception>
        /// <exception cref="System.Security.Cryptography.CryptographicException">The record or the master key is damaged.</exception>
        /// <exception cref="InvalidOperationException">The system refused to open the pages of the master key.</exception>
        public SecretAccess Open()
        {
            var record = LiveRecord();
            var plain = SecretBytes.Allocate(Length);

            try
            {
                _vault.Open(record, plain);
            }
            catch
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(plain);

                throw;
            }

            return new SecretAccess(plain);
        }

        /// <summary>
        /// Decrypts the secret into the buffer of the caller, which must have the length of the secret. The caller
        /// wipes that buffer. After a failed decryption the buffer holds zeros; the other errors do not write it.
        /// </summary>
        /// <exception cref="ArgumentException">The buffer has another length than the secret.</exception>
        /// <exception cref="ObjectDisposedException">The secret or its vault is disposed.</exception>
        /// <exception cref="System.Security.Cryptography.CryptographicException">The record or the master key is damaged.</exception>
        /// <exception cref="InvalidOperationException">The system refused to open the pages of the master key.</exception>
        public void WriteSecretIntoBuffer(ArraySegment<byte> buffer)
        {
            if (buffer.Count != Length)
            {
                throw new ArgumentException("The buffer must have the length of the secret.", nameof(buffer));
            }

            _vault.Open(LiveRecord(), buffer);
        }

        /// <summary>Lets the encrypted record go. After it this object does not read the secret; see the remarks of the class.</summary>
        public void Dispose()
        {
            Volatile.Write(ref _record, null);
        }

        private byte[] LiveRecord()
        {
            var record = Volatile.Read(ref _record);

            ObjectDisposedException.ThrowIf(record is null, this);

            return record;
        }
    }
}
