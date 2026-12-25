using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace SteamPrefill.Test;

// The daemon asks for the popular games with a client of its own.  .NET announces each request before it connects,
// and this sends the one for that list to a listener on this machine, which stays silent when it has no status.
internal sealed class PopularGamesAddress : IObserver<DiagnosticListener>, IObserver<KeyValuePair<string, object?>>, IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly ConcurrentBag<IDisposable> _subscriptions = new();
    private readonly EndPoint _address;

    internal PopularGamesAddress(string? status, string? body)
    {
        _listener.Start();
        _address = _listener.LocalEndpoint;
        if (status != null)
        {
            _ = AnswerAsync($"HTTP/1.1 {status}\r\nContent-Length: {body!.Length}\r\nConnection: close\r\n\r\n{body}");
        }
        _subscriptions.Add(DiagnosticListener.AllListeners.Subscribe(this));
    }

    internal bool Asked { get; private set; }

    internal void Refuse() => _listener.Stop();

    private async Task AnswerAsync(string answer)
    {
        while (true)
        {
            using TcpClient client = await _listener.AcceptTcpClientAsync();
            NetworkStream stream = client.GetStream();
            _ = await stream.ReadAsync(new byte[4096]);
            await stream.WriteAsync(Encoding.ASCII.GetBytes(answer));
        }
    }

    public void OnNext(DiagnosticListener source)
    {
        if (source.Name == "HttpHandlerDiagnosticListener")
        {
            _subscriptions.Add(source.Subscribe(this));
        }
    }

    public void OnNext(KeyValuePair<string, object?> message)
    {
        if (message.Key == "System.Net.Http.HttpRequestOut.Start"
            && message.Value!.GetType().GetProperty("Request")!.GetValue(message.Value) is HttpRequestMessage { RequestUri.AbsolutePath: "/ISteamChartsService/GetMostPlayedGames/v1/" } request)
        {
            Asked = true;
            request.RequestUri = new Uri($"http://{_address}/");
        }
    }

    public void OnCompleted()
    {
    }

    public void OnError(Exception error)
    {
    }

    public void Dispose()
    {
        foreach (IDisposable subscription in _subscriptions)
        {
            subscription.Dispose();
        }
        _listener.Stop();
    }
}
