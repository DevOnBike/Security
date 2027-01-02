using System.Security.Cryptography;
namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>
    /// The secret in an array that never moves, where the platform has no pages for it or the system refuses them.
    /// </summary>
    internal sealed class ArraySecretStore : SecretStore
    {
        private readonly byte[] _bytes;

        public ArraySecretStore(int length)
        {
            _bytes = SecretBytes.Allocate(length);
        }

        // An array has no finalizer of its own, and the store holds the only reference of the library:
        // the array is still there when this runs.
        ~ArraySecretStore()
        {
            CryptographicOperations.ZeroMemory(_bytes);
        }

        public override SecretProtection Protection => SecretProtection.None;

        public override Span<byte> Bytes => _bytes;

        public override void Seal(bool noAccessAtRest)
        {
        }

        public override void Open()
        {
        }

        public override void Close()
        {
        }

        public override void Dispose()
        {
            CryptographicOperations.ZeroMemory(_bytes);
            GC.SuppressFinalize(this);
        }
    }
}
