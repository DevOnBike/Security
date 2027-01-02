namespace DevOnBike.Security.Tests
{
    /// <summary>One operation. <c>Prepare</c> makes the keys outside the ledger and returns the operation; the
    /// operation returns the arrays that it gives to its caller.</summary>
    internal sealed record SecretWipeCase(string Name, bool Fails, Func<Func<byte[][]>> Prepare);
}
