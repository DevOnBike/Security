using DevOnBike.Heimdall.Cryptography;
using DevOnBike.Heimdall.PostQuantumCryptography.Abstractions;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.PostQuantumCryptography
{
    /// <summary>
    /// The one place that opens an <see cref="ISecret"/> for a KEM: the private key is in a buffer that never moves, for
    /// the time of one decapsulation, and the buffer is wiped also when the KEM throws.
    /// </summary>
    internal static class DecapsulationWithSecret
    {
        public static byte[] Decapsulate(IKeyDecapsulator decapsulator, ISecret privateKey, byte[] encapsulation)
        {
            // before the secret is open
            ArgumentNullException.ThrowIfNull(privateKey);
            ArgumentNullException.ThrowIfNull(encapsulation);

            using var key = PrivateKeyFromSecret.Open(privateKey);

            return decapsulator.Decapsulate(key, encapsulation);
        }
    }
}
