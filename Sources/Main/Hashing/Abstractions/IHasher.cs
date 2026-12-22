namespace DevOnBike.Heimdall.Hashing.Abstractions
{
    /// <summary>
    /// A cryptographic hash function for data. Do not hash passwords with it: it is fast and takes no salt; use
    /// <see cref="IPasswordHasher"/>.
    /// <para>
    /// Implementations: <see cref="Sha256"/> (SHA2-256), <see cref="Sha3256Facade"/> (SHA3-256; it uses the .NET class
    /// on Linux and Bouncy Castle elsewhere, because <see cref="Sha3256"/> needs SHA-3 in the operating system and throws
    /// without it), <see cref="BouncyCastleSha3256"/> and <see cref="BouncyCastleAsconHash256"/> (NIST SP 800-232).
    /// </para>
    /// </summary>
    public interface IHasher
    {
        /// <summary>
        /// Name of the hash algorithm, for example <c>SHA2-256</c> or <c>SHA3-256</c>. Store it next to a digest
        /// when the algorithm may change later.
        /// </summary>
        string Id { get; }

        /// <summary>
        /// Gets the size of the hash digest in bytes.
        /// </summary>
        int HashSizeInBytes { get; }

        /// <summary>
        /// Computes the hash of the provided data.
        /// </summary>
        /// <param name="source">The data to hash.</param>
        /// <returns>A byte array representing the computed hash digest.</returns>
        byte[] Hash(ReadOnlySpan<byte> source);

        /// <summary>
        /// Asynchronously computes the hash of a stream, read from its current position to its end. The stream is
        /// left open.
        /// </summary>
        /// <param name="source">The stream to hash.</param>
        /// <param name="cancellation">A token for cancelling the operation.</param>
        /// <returns>A task that represents the asynchronous hash operation, yielding a byte array with the computed hash digest.</returns>
        ValueTask<byte[]> HashAsync(Stream source, CancellationToken cancellation);
    }
}