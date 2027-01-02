namespace DevOnBike.Security.Tests.Pqc
{
    /// <summary>A signer with a key pair and one correct signature.</summary>
    internal sealed record SignerCase(
        Func<byte[], byte[], byte[], bool> Verify,
        byte[] PublicKey,
        byte[] PrivateKey,
        byte[] Signature);
}
