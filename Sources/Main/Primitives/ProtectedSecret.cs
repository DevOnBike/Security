using System.Buffers;
using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>
    /// Holds key material for as long as an application needs it, in pages that the object gets from the operating
    /// system: outside the managed heap, between two pages without access, and by default without access for any code
    /// between two uses. Linux also locks such a secret in physical memory, as far as its limit allows. Windows and
    /// macOS lock only a secret that stays readable between two uses
    /// (<see cref="ProtectedSecretOptions.NoAccessAtRest"/>). The library holds the master key of a
    /// <see cref="SecretVault"/> in it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Internal since 2027-01-02 (owner's decision, before the first release that has it): a user of the library
    /// takes a <see cref="SecretVault"/>, which holds any number of secrets with one object of this class. A span over
    /// pages that closed stops the process, and a user of the vault never gets such a span.
    /// </para>
    /// <para>
    /// What the system gave is in <see cref="Protection"/>. It is less where the system limits locked memory (a
    /// container, and Windows with its default working set). Where the platform has no such pages, or the system
    /// refuses them, the secret is in an array that never moves (<see cref="SecretProtection.None"/>). Name what you
    /// need in <see cref="ProtectedSecretOptions.Required"/>.
    /// </para>
    /// <para>
    /// What this does not do. The secret is protected between two uses, not during one: a primitive that takes the
    /// key copies it (into a buffer of this library that is wiped after the call, and from there into an object of
    /// the platform or of Bouncy Castle). Code that runs in the process can call <see cref="Expose{TState,TResult}"/>
    /// as the owner does. A debugger and every process that may read the memory of this one can change the
    /// protection of a page or read it through the system. A secret that came from a <see cref="string"/>, a
    /// configuration value or a deserializer has copies that this class never saw: write it into the pages with the
    /// <c>Create</c> overload that takes a delegate. An operation on a key that must never be in the memory of the
    /// process needs a key store of the system or a hardware module.
    /// </para>
    /// <para>
    /// Each secret takes at least one page of the system and two or three mappings, and the system limits the
    /// mappings of one process (<c>vm.max_map_count</c> on Linux). All members are safe to
    /// call from several threads. <see cref="Dispose"/> during a read waits for nothing: the pages are wiped and
    /// freed when the last reader returns.
    /// </para>
    /// </remarks>
    [DebuggerDisplay("Length = {Length}, Protection = {Protection}")]
    internal sealed class ProtectedSecret : ISecret
    {
        // The secrets with a read of Open that nobody ended yet. A SecretAccess that is never disposed does not keep
        // its secret alive: the span over the pages is an address and no reference. Without this set the finalizer
        // of the store would wipe and free the pages under that span, and the reader would have a key of zeros or the
        // pages of another mapping. With it, a read that nobody ends is the leak that SecretAccess describes.
        private static readonly HashSet<ProtectedSecret> WithOpenReads = [];
        private static readonly Lock WithOpenReadsGate = new();

        private readonly Lock _gate = new();
        private readonly SecretStore _store;
        private int _readers;
        private bool _disposed;

        // The reads that Open gave and that are not ended, by their tickets. A ticket ends once, so a second Dispose
        // of a SecretAccess, or the Dispose of a copy of it, cannot close the pages under another reader.
        private List<long>? _tickets;
        private long _lastTicket;

        /// <summary>The length of the secret in bytes.</summary>
        public int Length { get; }

        // Internal for the tests, which give a store that counts its calls.
        internal ProtectedSecret(SecretStore store, int length)
        {
            _store = store;
            Length = length;
        }

        /// <summary>
        /// What the operating system gave to this secret. After <see cref="Dispose"/> it is the last value of the
        /// secret while it existed.
        /// </summary>
        public SecretProtection Protection => _store.Protection;

        /// <summary>The address of the first byte of the secret, or zero for an array. For the tests.</summary>
        internal nint Address => _store.Address;

        /// <summary>
        /// Makes a secret of <paramref name="length"/> bytes that <paramref name="initializer"/> writes in its final
        /// place: decode, decrypt or derive the key straight into the span, so that no other copy exists. The span is
        /// valid during the call only and holds zeros at its start.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is below 1.</exception>
        /// <exception cref="InvalidOperationException">The system did not give a protection of <see cref="ProtectedSecretOptions.Required"/>, or refused to take the write access away.</exception>
        /// <exception cref="OutOfMemoryException">The process has no memory for the length.</exception>
        public static ProtectedSecret Create<TState>(int length, TState state, SpanAction<byte, TState> initializer, ProtectedSecretOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(initializer);

            var store = Allocate(length, options);

            try
            {
                initializer(store.Bytes, state);

                return Seal(store, length, options);
            }
            catch
            {
                store.Dispose();

                throw;
            }
        }

        /// <summary>
        /// Makes a secret with a copy of <paramref name="secret"/>. The source is the caller's to wipe; this overload
        /// cannot take back the copies that the source had before.
        /// </summary>
        /// <exception cref="ArgumentException"><paramref name="secret"/> is empty.</exception>
        /// <exception cref="InvalidOperationException">The system did not give a protection of <see cref="ProtectedSecretOptions.Required"/>.</exception>
        public static ProtectedSecret Create(ReadOnlySpan<byte> secret, ProtectedSecretOptions? options = null)
        {
            if (secret.IsEmpty)
            {
                throw new ArgumentException("A secret has at least one byte.", nameof(secret));
            }

            var store = Allocate(secret.Length, options);

            try
            {
                secret.CopyTo(store.Bytes);

                return Seal(store, secret.Length, options);
            }
            catch
            {
                store.Dispose();

                throw;
            }
        }

        /// <summary>Makes a secret of <paramref name="length"/> random bytes of the operating system, for a new key.</summary>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="length"/> is below 1.</exception>
        /// <exception cref="InvalidOperationException">The system did not give a protection of <see cref="ProtectedSecretOptions.Required"/>.</exception>
        public static ProtectedSecret CreateRandom(int length, ProtectedSecretOptions? options = null)
        {
            return Create(length, 0, static (bytes, _) => RandomNumberGenerator.Fill(bytes), options);
        }

        /// <summary>
        /// Opens the secret for the time of <paramref name="reader"/> and returns its result. Several threads can read
        /// at one time; a reader can call this method again.
        /// </summary>
        /// <exception cref="ObjectDisposedException">The secret was disposed.</exception>
        /// <exception cref="InvalidOperationException">The system refused to give access to the pages.</exception>
        public TResult Expose<TState, TResult>(TState state, SecretReader<TState, TResult> reader)
        {
            ArgumentNullException.ThrowIfNull(reader);

            Enter();

            try
            {
                return reader(_store.Bytes, state);
            }
            finally
            {
                Leave();
            }
        }

        /// <summary>As <see cref="Expose{TState,TResult}"/>, for a reader that returns nothing.</summary>
        /// <exception cref="ObjectDisposedException">The secret was disposed.</exception>
        /// <exception cref="InvalidOperationException">The system refused to give access to the pages.</exception>
        public void Expose<TState>(TState state, ReadOnlySpanAction<byte, TState> reader)
        {
            ArgumentNullException.ThrowIfNull(reader);

            Enter();

            try
            {
                reader(_store.Bytes, state);
            }
            finally
            {
                Leave();
            }
        }

        /// <summary>
        /// Opens the secret until the <see cref="SecretAccess.Dispose"/> of the result: the same read as
        /// <see cref="Expose{TState,TResult}"/>, in the form of a <c>using</c>. Several threads can have a read open
        /// at one time.
        /// <code>
        /// using var access = key.Open();
        /// </code>
        /// The caller ends this read, and the compiler does not check that. Read the remarks of
        /// <see cref="SecretAccess"/> before the first use; where a delegate fits, prefer <c>Expose</c>.
        /// </summary>
        /// <exception cref="ObjectDisposedException">The secret was disposed.</exception>
        /// <exception cref="InvalidOperationException">The system refused to give access to the pages.</exception>
        public SecretAccess Open()
        {
            long ticket;

            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);

                // before the pages open: after this line nothing in the block can fail but the system call itself,
                // and a refused call changes nothing
                var tickets = _tickets ??= [];

                tickets.EnsureCapacity(tickets.Count + 1);

                var first = tickets.Count == 0;

                if (first)
                {
                    Keep(this);
                }

                try
                {
                    if (_readers == 0)
                    {
                        _store.Open();
                    }
                }
                catch
                {
                    if (first)
                    {
                        LetGo(this);
                    }

                    throw;
                }

                _readers++;
                ticket = ++_lastTicket;
                tickets.Add(ticket);
            }

            return new SecretAccess(this, ticket, _store.Bytes);
        }

        /// <summary>Copies the secret into <paramref name="buffer"/>, which must have the length of the secret and is the caller's to wipe.</summary>
        /// <exception cref="ArgumentException"><paramref name="buffer"/> has another length than the secret.</exception>
        /// <exception cref="InvalidOperationException">The system refused to give access to the pages.</exception>
        /// <exception cref="ObjectDisposedException">The secret was disposed.</exception>
        public void WriteSecretIntoBuffer(ArraySegment<byte> buffer)
        {
            if (buffer.Count != Length)
            {
                throw new ArgumentException("The buffer must have the length of the secret.", nameof(buffer));
            }

            Enter();

            try
            {
                _store.Bytes.CopyTo(buffer);
            }
            finally
            {
                Leave();
            }
        }

        /// <summary>Wipes the secret and gives its pages back. During a read, that happens when the last reader returns.</summary>
        public void Dispose()
        {
            lock (_gate)
            {
                if (_disposed)
                {
                    return;
                }

                _disposed = true;

                if (_readers == 0)
                {
                    _store.Dispose();
                }
            }
        }

        private static SecretStore Allocate(int length, ProtectedSecretOptions? options)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);

            return SecretStore.Allocate(length, options ?? ProtectedSecretOptions.Default);
        }

        private static ProtectedSecret Seal(SecretStore store, int length, ProtectedSecretOptions? options)
        {
            options ??= ProtectedSecretOptions.Default;

            store.Seal(options.NoAccessAtRest);

            var missing = options.Required & ~store.Protection;

            if (missing != SecretProtection.None)
            {
                throw new InvalidOperationException("The operating system did not give a protection that the options require: " + missing.ToString() + ".");
            }

            return new ProtectedSecret(store, length);
        }

        private void Enter()
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);

                if (_readers == 0)
                {
                    _store.Open();
                }

                _readers++;
            }
        }

        private static void Keep(ProtectedSecret secret)
        {
            lock (WithOpenReadsGate)
            {
                WithOpenReads.Add(secret);
            }
        }

        private static void LetGo(ProtectedSecret secret)
        {
            lock (WithOpenReadsGate)
            {
                WithOpenReads.Remove(secret);
            }
        }

        /// <summary>Ends the read of one <see cref="SecretAccess"/>. A ticket that is not open does nothing.</summary>
        internal void Leave(long ticket)
        {
            lock (_gate)
            {
                if (_tickets is null || !_tickets.Remove(ticket))
                {
                    return;
                }

                if (_tickets.Count == 0)
                {
                    LetGo(this);
                }

                Leave();
            }
        }

        private void Leave()
        {
            lock (_gate)
            {
                _readers--;

                if (_readers > 0)
                {
                    return;
                }

                if (_disposed)
                {
                    _store.Dispose();
                }
                else
                {
                    _store.Close();
                }
            }
        }
    }
}
