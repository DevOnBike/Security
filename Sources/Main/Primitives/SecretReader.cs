namespace DevOnBike.Heimdall.Primitives
{
    /// <summary>Reads a secret that is open for the time of this call only. Do not keep the span, and make no copy that outlives the call.</summary>
    internal delegate TResult SecretReader<in TState, out TResult>(ReadOnlySpan<byte> secret, TState state);
}
