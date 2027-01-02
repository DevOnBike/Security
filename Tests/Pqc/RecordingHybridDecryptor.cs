using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// A hybrid decryptor as a caller wrote it before 11.3.0: it has the overload with key objects only. It keeps the
    /// arrays of both keys (the classical one first), and what they held during the call.
    /// </summary>
    internal sealed class RecordingHybridDecryptor : IHybridDecryptor
    {
        public byte[][] KeyArrays { get; private set; }

        public byte[][] KeysDuringTheCall { get; private set; }

        public IHybridCiphertext Ciphertext { get; private set; }

        public Exception FailWith { get; init; }

        public byte[] Decrypt(IHybridCiphertext hybridCiphertext, IAsymmetricPrivateKey classicalPrivateKey, IAsymmetricPrivateKey pqcPrivateKey)
        {
            Ciphertext = hybridCiphertext;
            KeyArrays = [classicalPrivateKey.Content, pqcPrivateKey.Content];
            KeysDuringTheCall = KeyArrays.Select(key => key.ToArray()).ToArray();

            return FailWith is { } failure ? throw failure : [1, 2, 3];
        }
    }
}
