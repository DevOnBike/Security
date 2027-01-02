using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;

namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>
    /// A decapsulator as a caller wrote it before 11.3.0: it has the overload with a key object only. It keeps the array of
    /// the key, and what that array held during the call.
    /// </summary>
    internal sealed class RecordingDecapsulator : IKeyDecapsulator
    {
        public byte[] KeyArray { get; private set; }

        public byte[] KeyDuringTheCall { get; private set; }

        public bool KeyNeverMoves { get; private set; }

        public string AlgorithmName { get; private set; }

        public byte[] Encapsulation { get; private set; }

        /// <summary>Runs inside the call, before it returns.</summary>
        public Action DuringTheCall { get; init; }

        public Exception FailWith { get; init; }

        public byte[] Decapsulate(IAsymmetricPrivateKey privateKey, byte[] encapsulation)
        {
            KeyArray = privateKey.Content;
            KeyNeverMoves = GC.GetGeneration(KeyArray) == GC.MaxGeneration;
            KeyDuringTheCall = KeyArray.ToArray();
            AlgorithmName = privateKey.AlgorithmName;
            Encapsulation = encapsulation;
            DuringTheCall?.Invoke();

            return FailWith is { } failure ? throw failure : [1, 2, 3];
        }
    }
}
