using DevOnBike.Heimdall.Exceptions;

namespace DevOnBike.Heimdall.Certificates
{
    /// <summary>The processor time that the iteration counts of one file may cost, counted before each derivation.</summary>
    internal sealed class PfxWorkBudget
    {
        private long _rounds;

        /// <param name="iterations">The iteration count that the file states.</param>
        /// <param name="keyLength">The bytes that are derived.</param>
        /// <param name="hashLength">The bytes of one hash: a longer key costs all iterations again for each block.</param>
        public void Derive(int iterations, int keyLength, int hashLength)
        {
            InvalidPfxException.ThrowIfIterationsAreOutOfRange(iterations is < 1 or > PfxLimits.MaxIterations);

            _rounds += (long)iterations * ((keyLength + hashLength - 1) / hashLength);

            InvalidPfxException.ThrowIfTooManyRounds(_rounds > PfxLimits.MaxTotalRounds);
        }
    }
}
