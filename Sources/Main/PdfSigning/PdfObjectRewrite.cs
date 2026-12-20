namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// An existing object re-emitted in an incremental update with a few splices applied.
    /// Offsets refer to <see cref="Data"/> (the file, or the decoded object stream the object lived in);
    /// everything outside the splices is copied byte for byte.
    /// </summary>
    internal sealed class PdfObjectRewrite
    {
        private readonly List<(int Position, int Length, string Text)> _edits = new();

        public PdfObjectRewrite(PdfRef reference, byte[] data, int start, int end)
        {
            Reference = reference;
            Data = data;
            Start = start;
            End = end;
        }

        public PdfRef Reference { get; }

        public byte[] Data { get; }

        public int Start { get; }

        public int End { get; }

        /// <summary>Inserts <paramref name="text"/> before the character at <paramref name="position"/>.</summary>
        public void Insert(int position, string text) => _edits.Add((position, 0, text));

        /// <summary>Replaces the characters in <c>[start, end)</c> with <paramref name="text"/>.</summary>
        public void Replace(int start, int end, string text) => _edits.Add((start, end - start, text));

        public string Render()
        {
            var text = new System.Text.StringBuilder(System.Text.Encoding.Latin1.GetString(Data, Start, End - Start));

            // apply from the back so earlier offsets stay valid; equal positions keep insertion order
            foreach (var (position, length, replacement) in _edits.Select((edit, index) => (edit, index))
                         .OrderByDescending(x => x.edit.Position).ThenByDescending(x => x.index).Select(x => x.edit))
            {
                text.Remove(position - Start, length).Insert(position - Start, replacement);
            }

            return text.ToString();
        }
    }
}
