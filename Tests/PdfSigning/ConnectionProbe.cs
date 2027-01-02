using System.Net;
using System.Net.Sockets;
using System.Text;

namespace DevOnBike.Security.Tests.PdfSigning
{
    /// <summary>A loopback listener that counts the connections made to it and answers each with 404.</summary>
    internal sealed class ConnectionProbe : IDisposable
    {
        private static readonly byte[] NotFound = Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");

        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly ManualResetEventSlim _connected = new();
        private int _connections;

        public ConnectionProbe()
        {
            _listener.Start();
            _ = AcceptAsync();
        }

        public int Connections => Volatile.Read(ref _connections);

        public string Url(string file) => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/{file}";

        public bool WaitForConnection(TimeSpan timeout) => _connected.Wait(timeout);

        public void Dispose() => _listener.Stop();

        private async Task AcceptAsync()
        {
            try
            {
                while (true)
                {
                    using var client = await _listener.AcceptTcpClientAsync();

                    Interlocked.Increment(ref _connections);
                    _connected.Set();

                    try
                    {
                        await client.GetStream().WriteAsync(NotFound);
                    }
                    catch (IOException)
                    {
                        // the caller hung up first; the connection is counted
                    }
                }
            }
            catch (Exception exception) when (exception is SocketException or ObjectDisposedException or InvalidOperationException)
            {
                // the listener was stopped: the test is over
            }
        }
    }
}
