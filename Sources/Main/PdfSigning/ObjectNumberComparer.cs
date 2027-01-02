namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Compares object numbers and offsets of a file for a hash table, with a hash that the file cannot predict (the seed of
    /// <see cref="HashCode"/> is random for each process).
    /// <para>
    /// The default hash of an <see cref="int"/> is its value. A file whose object numbers are multiples of the size of the table
    /// then puts all of them into one chain: with 36,000 such numbers each lookup walked 36,000 entries. Each table with a
    /// number of the file as its key uses this comparer.
    /// </para>
    /// </summary>
    internal sealed class ObjectNumberComparer : IEqualityComparer<int>
    {
        public static ObjectNumberComparer Instance { get; } = new();

        private ObjectNumberComparer()
        {
        }

        public bool Equals(int x, int y) => x == y;

        public int GetHashCode(int number) => HashCode.Combine(number);
    }
}
