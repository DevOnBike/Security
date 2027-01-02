using System.IO.Compression;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Decodes the streams the signer has to read itself: cross-reference streams and object streams.
    /// Supports no filter or <c>/FlateDecode</c>, optionally with a PNG predictor (the form every
    /// xref stream writer uses). Page content and images are never decoded.
    /// </summary>
    internal static class PdfStreamDecoder
    {
        /// <summary>Upper bound for a decoded structural stream; protects against decompression bombs.</summary>
        private const int MaxDecodedLength = PdfLimits.MaxDecodedStream;

        public static byte[] Decode(PdfDictionary dictionary, byte[] raw)
        {
            var filters = ReadFilters(dictionary);

            if (filters.Count == 0)
            {
                return raw;
            }

            if (filters.Count > 1 || filters[0] is not ("/FlateDecode" or "/Fl"))
            {
                throw new NotSupportedException(
                    $"A structural stream uses the filter chain '{string.Join(' ', filters)}'; only /FlateDecode is supported.");
            }

            byte[] inflated;

            try
            {
                using var source = new MemoryStream(raw);
                using var zlib = new ZLibStream(source, CompressionMode.Decompress);
                using var sink = new MemoryStream();

                var buffer = new byte[8192];
                int read;

                while ((read = zlib.Read(buffer, 0, buffer.Length)) > 0)
                {
                    if (sink.Length + read > MaxDecodedLength)
                    {
                        throw new FormatException("Malformed PDF: a structural stream is implausibly large once decompressed.");
                    }

                    sink.Write(buffer, 0, read);
                }

                inflated = sink.ToArray();
            }
            catch (Exception exception) when (exception is InvalidDataException or IOException)
            {
                // a corrupt deflate stream surfaces as ZLibException (an IOException), not only InvalidDataException
                throw new FormatException("Malformed PDF: a structural stream does not inflate.", exception);
            }

            var parameters = ReadDecodeParameters(dictionary);

            if (parameters is null || parameters.GetInt("/Predictor") is not int predictor || predictor == 1)
            {
                return inflated;
            }

            if (predictor < 10)
            {
                throw new NotSupportedException($"The TIFF predictor ({predictor}) is not supported in structural streams.");
            }

            // an entry that is absent, that is not a plain integer, or that is 0 gets the default of the format
            var colors = parameters.GetInt("/Colors") is int c && c != 0 ? c : 1;
            var bits = parameters.GetInt("/BitsPerComponent") is int b && b != 0 ? b : 8;
            var columns = parameters.GetInt("/Columns") is int n && n != 0 ? n : 1;

            // the row length is computed from numbers in the file: keep them in a sane range (and compute it in long below)
            if (colors is < 1 or > 32 || bits is not (1 or 2 or 4 or 8 or 16) || columns is < 1 or > (1 << 24))
            {
                throw new FormatException("Malformed PDF: the predictor parameters are out of range.");
            }

            return UndoPngPredictor(inflated, colors, bits, columns);
        }

        private static List<string> ReadFilters(PdfDictionary dictionary)
        {
            var filters = new List<string>();

            if (dictionary.Find("/Filter") is not PdfEntry entry)
            {
                return filters;
            }

            foreach (var part in dictionary.Text(entry).Split(['[', ']', ' ', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries))
            {
                filters.Add(part);
            }

            return filters;
        }

        private static PdfDictionary? ReadDecodeParameters(PdfDictionary dictionary)
        {
            if (dictionary.Find("/DecodeParms") is not PdfEntry entry)
            {
                return null;
            }

            var scanner = new PdfScanner(dictionary.Data, entry.ValueStart);

            if (scanner.Peek("["))
            {
                scanner.Position++;
            }

            return scanner.Peek("<<") ? scanner.ReadDictionary() : null;
        }

        private static byte[] UndoPngPredictor(byte[] data, int colors, int bitsPerComponent, int columns)
        {
            var bytesPerPixel = Math.Max(1, colors * bitsPerComponent / 8);
            var rowBytes = ((long)colors * bitsPerComponent * columns + 7) / 8;

            if (rowBytes > data.Length)
            {
                throw new FormatException("Malformed PDF: the predictor row layout does not match the stream length.");
            }

            var rowLength = (int)rowBytes;
            var stride = rowLength + 1;

            if (rowLength <= 0 || data.Length % stride != 0)
            {
                throw new FormatException("Malformed PDF: the predictor row layout does not match the stream length.");
            }

            var rows = data.Length / stride;
            var result = new byte[rows * rowLength];

            for (var row = 0; row < rows; row++)
            {
                var filter = data[row * stride];
                var source = row * stride + 1;
                var target = row * rowLength;
                var above = target - rowLength;

                for (var i = 0; i < rowLength; i++)
                {
                    var raw = data[source + i];
                    var left = i >= bytesPerPixel ? result[target + i - bytesPerPixel] : 0;
                    var up = row > 0 ? result[above + i] : 0;
                    var upLeft = row > 0 && i >= bytesPerPixel ? result[above + i - bytesPerPixel] : 0;

                    result[target + i] = filter switch
                    {
                        0 => raw,
                        1 => (byte)(raw + left),
                        2 => (byte)(raw + up),
                        3 => (byte)(raw + ((left + up) >> 1)),
                        4 => (byte)(raw + Paeth(left, up, upLeft)),
                        _ => throw new FormatException($"Malformed PDF: unknown PNG predictor filter {filter}.")
                    };
                }
            }

            return result;
        }

        private static int Paeth(int left, int up, int upLeft)
        {
            var estimate = left + up - upLeft;
            var distanceLeft = Math.Abs(estimate - left);
            var distanceUp = Math.Abs(estimate - up);
            var distanceUpLeft = Math.Abs(estimate - upLeft);

            if (distanceLeft <= distanceUp && distanceLeft <= distanceUpLeft)
            {
                return left;
            }

            return distanceUp <= distanceUpLeft ? up : upLeft;
        }
    }
}
