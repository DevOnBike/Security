namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>Where the bytes of one <see cref="ProtectedSecret"/> are. The owner calls it under its lock.</summary>
    internal abstract class SecretStore : IDisposable
    {
        public abstract SecretProtection Protection { get; }

        /// <summary>The bytes. Writable from the allocation to <see cref="Seal"/>, readable between <see cref="Open"/> and <see cref="Close"/>.</summary>
        public abstract Span<byte> Bytes { get; }

        /// <summary>The address of the first byte, or zero for an array. For the tests.</summary>
        public virtual nint Address => 0;

        /// <summary>After the one write: takes the bytes to their state between two uses.</summary>
        public abstract void Seal(bool noAccessAtRest);

        /// <summary>Before the first reader. Throws when the system refuses, and then nothing has changed.</summary>
        public abstract void Open();

        /// <summary>After the last reader.</summary>
        public abstract void Close();

        public abstract void Dispose();

        public static SecretStore Allocate(int length, ProtectedSecretOptions options)
        {
            if (!options.WithoutSystemPages)
            {
                var pages = SecretPages.TryAllocate(length, out var protection);

                if (pages != null)
                {
                    return new PageSecretStore(pages, protection);
                }
            }

            return new ArraySecretStore(length);
        }
    }
}
