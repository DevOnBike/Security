using System.Security.Cryptography;
using System.Text;

namespace DevOnBike.Heimdall.PdfSigning
{
    /// <summary>
    /// Read access to the bytes of a PDF: an array held in memory, or a seekable <see cref="Stream"/> read through a small
    /// page cache, so that the parser can work on a file without loading it. Positions are 32-bit, so a document may
    /// be at most <see cref="int.MaxValue"/> bytes long.
    /// </summary>
    internal sealed class PdfBytes
    {
        private const int PageSize = 64 * 1024;
        private const int MaxCachedPages = 64;

        private readonly byte[]? _array;
        private readonly Stream? _stream;
        private readonly long _origin;
        private readonly byte[]?[]? _pages;
        private readonly Queue<int> _loaded = new();

        public PdfBytes(byte[] array)
        {
            ArgumentNullException.ThrowIfNull(array);

            _array = array;
            Length = array.Length;
        }

        /// <param name="stream">Seekable stream positioned anywhere; reads are absolute from <paramref name="origin"/>.</param>
        /// <param name="origin">Stream position of the document's first byte.</param>
        /// <param name="length">Number of document bytes.</param>
        public PdfBytes(Stream stream, long origin, long length)
        {
            ArgumentNullException.ThrowIfNull(stream);

            if (!stream.CanSeek || !stream.CanRead)
            {
                throw new ArgumentException("The stream must be readable and seekable.", nameof(stream));
            }

            if (length > int.MaxValue)
            {
                throw new NotSupportedException("PDF documents larger than 2 GB are not supported.");
            }

            _stream = stream;
            _origin = origin;
            Length = (int)length;
            _pages = new byte[(Length + PageSize - 1) / PageSize][];
        }

        public int Length { get; }

        public byte this[int index]
        {
            get
            {
                if (_array is not null)
                {
                    return (uint)index < (uint)_array.Length ? _array[index] : throw OutOfRange();
                }

                if ((uint)index >= (uint)Length)
                {
                    throw OutOfRange();
                }

                return GetPage(index / PageSize)[index % PageSize];
            }
        }

        public byte[] ToArray(int start, int length)
        {
            if (start < 0 || length < 0 || start + (long)length > Length)
            {
                throw OutOfRange();
            }

            if (_array is not null)
            {
                return _array.AsSpan(start, length).ToArray();
            }

            var result = new byte[length];

            ReadAt(start, result);

            return result;
        }

        public string Latin1(int start, int length) => Encoding.Latin1.GetString(ToArray(start, length));

        /// <summary>Offset of the first occurrence of <paramref name="needle"/> at or after <paramref name="start"/>, or -1.</summary>
        public int IndexOf(ReadOnlySpan<byte> needle, int start)
        {
            if (start < 0 || start > Length)
            {
                throw OutOfRange();
            }

            if (_array is not null)
            {
                var found = _array.AsSpan(start).IndexOf(needle);

                return found < 0 ? -1 : start + found;
            }

            var buffer = new byte[PageSize + needle.Length];
            var position = start;

            while (position < Length)
            {
                var read = Math.Min(buffer.Length, Length - position);

                ReadAt(position, buffer.AsSpan(0, read));

                var found = buffer.AsSpan(0, read).IndexOf(needle);

                if (found >= 0)
                {
                    return position + found;
                }

                if (read < buffer.Length)
                {
                    break;
                }

                position += PageSize; // the overlap of needle.Length bytes catches matches across the boundary
            }

            return -1;
        }

        /// <summary>
        /// Writes the whole document to <paramref name="destination"/> and feeds it to <paramref name="hash"/> (when given), in chunks.
        /// </summary>
        public void CopyTo(Stream destination, IncrementalHash? hash)
        {
            var buffer = new byte[PageSize];

            for (var position = 0; position < Length;)
            {
                var read = Math.Min(buffer.Length, Length - position);

                CopyChunk(position, buffer.AsSpan(0, read));

                hash?.AppendData(buffer, 0, read);
                destination.Write(buffer, 0, read);

                position += read;
            }
        }

        /// <summary>Asynchronous variant of <see cref="CopyTo"/>.</summary>
        public async Task CopyToAsync(Stream destination, IncrementalHash? hash, CancellationToken cancellationToken)
        {
            var buffer = new byte[PageSize];

            for (var position = 0; position < Length;)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var read = Math.Min(buffer.Length, Length - position);

                CopyChunk(position, buffer.AsSpan(0, read));

                hash?.AppendData(buffer, 0, read);
                await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);

                position += read;
            }
        }

        /// <summary>Offsets come from the (possibly hostile) file, so an offset outside it means a malformed file.</summary>
        private static FormatException OutOfRange() => new("Malformed PDF: an offset points outside the file.");

        private void CopyChunk(int position, Span<byte> destination)
        {
            if (_array is not null)
            {
                _array.AsSpan(position, destination.Length).CopyTo(destination);
            }
            else
            {
                ReadAt(position, destination);
            }
        }

        private void ReadAt(int position, Span<byte> destination)
        {
            var stream = _stream!; // a document over an array does not come here: the callers tested _array

            stream.Position = _origin + position;
            stream.ReadExactly(destination);
        }

        private byte[] GetPage(int index)
        {
            var pages = _pages!; // a document over a stream has pages; the callers tested _array
            var page = pages[index];

            if (page is not null)
            {
                return page;
            }

            if (_loaded.Count >= MaxCachedPages)
            {
                pages[_loaded.Dequeue()] = null;
            }

            var length = Math.Min(PageSize, Length - index * PageSize);

            page = new byte[length];

            ReadAt(index * PageSize, page);

            pages[index] = page;
            _loaded.Enqueue(index);

            return page;
        }
    }
}
