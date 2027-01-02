using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>
    /// A time-stamping authority on a loopback socket that sends the headers and half of a correct answer at once and the
    /// other half after <paramref name="pause"/>.
    /// </summary>
    internal sealed class SlowLoopbackAuthority : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        private readonly FakeTimestampAuthority _authority = new();
        private readonly System.Collections.Concurrent.ConcurrentQueue<string> _events = new();
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private readonly TimeSpan _pause;
        private readonly Task _loop;

        public SlowLoopbackAuthority(TimeSpan pause)
        {
            _pause = pause;
            _listener.Start();
            Uri = new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/tsa");
            _loop = Task.Run(AcceptAsync);
        }

        public Uri Uri { get; }

        /// <summary>What the listener did and when, for the message of a failed assertion about time.</summary>
        public string Timeline(TimeSpan callTook) =>
            $"the call took {callTook.TotalMilliseconds:F0} ms; listener (ms since it started): {string.Join(", ", _events)}; now {_clock.ElapsedMilliseconds}";

        private void Note(string what) => _events.Enqueue($"{what} {_clock.ElapsedMilliseconds}");

        private async Task AcceptAsync()
        {
            try
            {
                while (true)
                {
                    var connection = await _listener.AcceptTcpClientAsync(_stop.Token);

                    Note("accepted");
                    _ = Task.Run(() => ServeAsync(connection));
                }
            }
            catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // the test is over
            }
        }

        private async Task ServeAsync(TcpClient connection)
        {
            try
            {
                using var owned = connection;

                var stream = connection.GetStream();
                var buffer = new byte[64 * 1024];
                var total = 0;
                int headEnd;
                string head;

                do
                {
                    var read = await stream.ReadAsync(buffer.AsMemory(total), _stop.Token);

                    if (read <= 0)
                    {
                        return;
                    }

                    total += read;
                    head = Encoding.Latin1.GetString(buffer, 0, total);
                    headEnd = head.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                }
                while (headEnd < 0);

                var length = int.Parse(Regex.Match(head, @"Content-Length: (\d+)", RegexOptions.IgnoreCase).Groups[1].Value);

                while (total < headEnd + 4 + length)
                {
                    var read = await stream.ReadAsync(buffer.AsMemory(total), _stop.Token);

                    if (read <= 0)
                    {
                        return;
                    }

                    total += read;
                }

                using var invoker = new HttpMessageInvoker(_authority, disposeHandler: false);
                using var request = new HttpRequestMessage(HttpMethod.Post, "http://tsa.invalid/")
                {
                    Content = new ByteArrayContent(buffer, headEnd + 4, length)
                };

                request.Content.Headers.ContentType = new("application/timestamp-query");

                using var response = await invoker.SendAsync(request, _stop.Token);

                var answer = await response.Content.ReadAsByteArrayAsync(_stop.Token);
                var half = answer.Length / 2;

                await stream.WriteAsync(Encoding.Latin1.GetBytes(
                    $"HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\nContent-Length: {answer.Length}\r\n\r\n"), _stop.Token);
                await stream.WriteAsync(answer.AsMemory(0, half), _stop.Token);
                await stream.FlushAsync(_stop.Token);
                Note("first half sent");
                await Task.Delay(_pause, _stop.Token);
                await stream.WriteAsync(answer.AsMemory(half), _stop.Token);
                await stream.FlushAsync(_stop.Token);
                Note("second half sent");
                await Task.Delay(TimeSpan.FromSeconds(3), _stop.Token);
                Note("closed");
            }
            catch (Exception exception) when (exception is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
            {
                // the client went away, or the test is over
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            await _loop;
            _stop.Dispose();
            _authority.Dispose();
        }
    }
}
