namespace DevOnBike.Heimdall.PostQuantumCryptography.Contracts
{
    /// <summary>
    /// Result of a stateful signature operation. The signature is only safe to
    /// release after <see cref="UpdatedPrivateKey"/> has replaced the stored key.
    /// </summary>
    public class StatefulSignatureResult
    {
        /// <summary>
        /// The signature over the data.
        /// </summary>
        public byte[] Signature { get; init; } = null!; // every result of a signer has it

        /// <summary>
        /// The advanced private key state, in the encoding of the key that was passed in. MUST overwrite the previously stored
        /// private key — reusing the old state forfeits all security. It is secret material, like the key it replaces.
        /// </summary>
        public byte[] UpdatedPrivateKey { get; init; } = null!; // every result of a signer has it

        /// <summary>
        /// Signatures still available after this one.
        /// </summary>
        public long RemainingSignatures { get; init; }
    }
}
