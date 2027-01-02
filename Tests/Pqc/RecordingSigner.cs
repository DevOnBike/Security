using DevOnBike.Heimdall.Cryptography.Abstractions;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// A signer as a caller wrote it before 11.3.0: it has the earlier overloads only. It keeps the array that it got as
    /// its private key, and what that array held during the call.
    /// </summary>
    internal sealed class RecordingSigner : ISigner
    {
        public byte[] KeyArray { get; private set; }

        public byte[] KeyDuringTheCall { get; private set; }

        public bool KeyNeverMoves { get; private set; }

        public byte[] Data { get; private set; }

        public Exception FailWith { get; init; }

        public byte[] CreateSignature(byte[] data, byte[] privateKey)
        {
            KeyNeverMoves = GC.GetGeneration(privateKey) == GC.MaxGeneration;
            KeyArray = privateKey;
            KeyDuringTheCall = privateKey.ToArray();
            Data = data;

            return FailWith is { } failure ? throw failure : [1, 2, 3];
        }

        public byte[] CreateSignature(byte[] data, IAsymmetricKeyPair keyPair) => throw new NotSupportedException();

        public bool VerifySignature(byte[] data, byte[] signature, byte[] publicKey) => throw new NotSupportedException();

        public bool VerifySignature(byte[] data, byte[] signature, IAsymmetricKeyPair keyPair) => throw new NotSupportedException();
    }
}
