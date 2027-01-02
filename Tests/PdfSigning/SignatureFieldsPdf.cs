using System.Text;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// Writes a document whose signature fields have byte ranges of the caller's choice. The signatures are not over the
    /// document, because these documents are for the work of the validator and not for its verdict.
    /// </summary>
    internal static class SignatureFieldsPdf
    {
        /// <summary>
        /// A document with <paramref name="fields"/> signature fields (<c>s0</c>, <c>s1</c>, ...), one <c>/Contents</c> gap for each
        /// of <paramref name="structures"/>, and <paramref name="padding"/> bytes behind the gaps.
        /// </summary>
        /// <param name="range">
        /// Gives the last three numbers of the <c>/ByteRange</c> of a field from its index, the gaps (offset of '&lt;' and offset
        /// behind '&gt;') and the length of the document.
        /// </param>
        public static byte[] Create(int fields, IReadOnlyList<byte[]> structures, int padding, Func<int, IReadOnlyList<(int Start, int End)>, int, (int GapStart, int GapEnd, int Tail)> range)
        {
            var text = new StringBuilder("%PDF-1.7\n");
            var offsets = new List<int>();

            void Object(string body)
            {
                offsets.Add(text.Length);
                text.Append(offsets.Count).Append(" 0 obj\n").Append(body).Append("\nendobj\n");
            }

            Object($"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [{string.Join(' ', Enumerable.Range(4, fields).Select(i => $"{i} 0 R"))}] >> >>");
            Object("<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
            Object("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>");

            const string start = "<< /Type /Sig /SubFilter /adbe.pkcs7.detached /ByteRange [0 ";

            var ranges = new int[fields];

            for (var i = 0; i < fields; i++)
            {
                var field = $"<< /FT /Sig /T (s{i}) /V {start}";

                Object($"{field}{new string(' ', 32)}] >> >>");
                ranges[i] = offsets[^1] + $"{offsets.Count} 0 obj\n".Length + field.Length;
            }

            var gaps = new List<(int, int)>();

            foreach (var structure in structures)
            {
                text.Append('%');

                var gap = text.Length;

                text.Append('<').Append(Convert.ToHexString(structure)).Append('>');
                gaps.Add((gap, text.Length));
                text.Append('\n');
            }

            text.Append('%').Append('A', padding).Append('\n');

            var xref = text.Length;

            text.Append("xref\n0 ").Append(offsets.Count + 1).Append("\n0000000000 65535 f \n");

            foreach (var offset in offsets)
            {
                text.Append(offset.ToString("D10")).Append(" 00000 n \n");
            }

            text.Append("trailer\n<< /Size ").Append(offsets.Count + 1).Append(" /Root 1 0 R >>\nstartxref\n").Append(xref).Append("\n%%EOF\n");

            var pdf = Encoding.Latin1.GetBytes(text.ToString());

            for (var i = 0; i < fields; i++)
            {
                var (gapStart, gapEnd, tail) = range(i, gaps, pdf.Length);

                Encoding.Latin1.GetBytes($"{gapStart:D10} {gapEnd:D10} {tail:D10}").CopyTo(pdf, ranges[i]);
            }

            return pdf;
        }
    }
}
