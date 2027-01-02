using DevOnBike.Heimdall.Cryptography.Abstractions;
using DevOnBike.Heimdall.Primitives;
using Microsoft.AspNetCore.DataProtection;

namespace DevOnBike.Heimdall.Cryptography
{
    /// <summary>
    /// The one place that opens an <see cref="ISecret"/> for a signer: the private key is in a buffer that never moves,
    /// for the time of one signature, and the buffer is wiped also when the signer throws.
    /// </summary>
    internal static class SigningWithSecret
    {
        public static byte[] Sign(ISigner signer, byte[] data, ISecret privateKey)
        {
            // before the secret is open. Some signers take data that is null as an empty message, and sign it
            ArgumentNullException.ThrowIfNull(data);
            ArgumentNullException.ThrowIfNull(privateKey);

            using var key = SafeByteArray.Create(privateKey.Length);

            privateKey.Fill(key);

            return signer.CreateSignature(data, (byte[])key);
        }
    }
}
