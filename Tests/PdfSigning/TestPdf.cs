using System.Text;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// Builds small, valid PDFs with a classic xref table (the layout Skia/QuestPDF produces).
    /// </summary>
    internal static class TestPdf
    {
        public static byte[] Create(string pageExtras = "", string catalogExtras = "", string trailerExtras = "")
        {
            var builder = new StringBuilder("%PDF-1.7\n%\u00e2\u00e3\u00cf\u00d3\n");
            var offsets = new List<int>();

            void Object(string body)
            {
                offsets.Add(builder.Length);
                builder.Append(offsets.Count).Append(" 0 obj\n").Append(body).Append("\nendobj\n");
            }

            Object($"<< /Type /Catalog /Pages 2 0 R {catalogExtras} >>");
            Object("<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
            Object($"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R {pageExtras} >>");

            var content = "0 0 m 100 100 l S";

            Object($"<< /Length {content.Length} >>\nstream\n{content}\nendstream");

            var xref = builder.Length;

            builder.Append("xref\n0 5\n0000000000 65535 f \n");

            foreach (var offset in offsets)
            {
                builder.Append(offset.ToString("D10")).Append(" 00000 n \n");
            }

            builder.Append("trailer\n<< /Size 5 /Root 1 0 R /ID [<0123456789ABCDEF0123456789ABCDEF> <0123456789ABCDEF0123456789ABCDEF>] ")
                .Append(trailerExtras).Append(">>\nstartxref\n").Append(xref).Append("\n%%EOF\n");

            return Encoding.Latin1.GetBytes(builder.ToString());
        }

        /// <summary>Appends an incremental update that redefines the first page.</summary>
        public static byte[] WithUpdatedPage(byte[] pdf, string pageExtras)
        {
            var previousXref = int.Parse(Encoding.Latin1.GetString(pdf).Split("startxref\n")[^1].Split('\n')[0]);
            var builder = new StringBuilder();
            var pageOffset = pdf.Length;

            builder.Append("3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R ")
                .Append(pageExtras).Append(" >>\nendobj\n");

            var xref = pdf.Length + builder.Length;

            builder.Append("xref\n3 1\n").Append(pageOffset.ToString("D10")).Append(" 00000 n \n")
                .Append("trailer\n<< /Size 5 /Root 1 0 R /Prev ").Append(previousXref).Append(" >>\nstartxref\n")
                .Append(xref).Append("\n%%EOF\n");

            return [.. pdf, .. Encoding.Latin1.GetBytes(builder.ToString())];
        }

        /// <summary>A file whose startxref points at an xref stream object instead of a classic table.</summary>
        public static byte[] CreateWithXrefStream()
        {
            const string head = "%PDF-1.7\n";
            const string xrefObject = "9 0 obj\n<< /Type /XRef /Size 10 /Root 1 0 R >>\nstream\n\nendstream\nendobj\n";

            return Encoding.Latin1.GetBytes($"{head}{xrefObject}startxref\n{head.Length}\n%%EOF\n");
        }
    }
}
