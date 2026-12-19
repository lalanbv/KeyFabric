using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// A bounded loopback fixture for RT-02. The scope and attempt are test doubles.
// Each line reports the case result and what the loopback receiver observed
// (TLS outcome, how reading ended, request and byte counts, header presence);
// never request bytes.
using RSA rootKey = RSA.Create(2048);
using RSA leafKey = RSA.Create(2048);
DateTimeOffset now = DateTimeOffset.UtcNow;
var rootRequest = new CertificateRequest(
    "CN=KeyFabric loopback test root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
using X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddMinutes(-5), now.AddMinutes(10));

var leafRequest = new CertificateRequest(
    "CN=localhost", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
var names = new SubjectAlternativeNameBuilder();
names.AddDnsName("localhost");
leafRequest.CertificateExtensions.Add(names.Build());
leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
leafRequest.CertificateExtensions.Add(
    new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
using X509Certificate2 leafPublic = leafRequest.Create(
    root, now.AddMinutes(-5), now.AddMinutes(5), RandomNumberGenerator.GetBytes(16));
using X509Certificate2 signedLeaf = leafPublic.CopyWithPrivateKey(leafKey);
// Schannel needs a key handle from a regular PKCS#12 import. The temporary
// key remains tied to the lifetime of the imported certificate.
byte[] pfx = signedLeaf.Export(X509ContentType.Pkcs12);
using X509Certificate2 leaf = ImportServerCertificate(pfx);

foreach (RevocationPoint point in Enum.GetValues<RevocationPoint>())
{
    string observed = await Exercise(point, root, leaf);
    Console.WriteLine($"RT-02 {point}: passed ({observed})");
}
string wrongTarget = await RejectHandshake(root, leaf, "wrong target", trustRoot: true);
Console.WriteLine($"RT-02 WrongTarget: passed ({wrongTarget})");
string untrustedRoot = await RejectHandshake(root, leaf, "untrusted root", trustRoot: false);
Console.WriteLine($"RT-02 UntrustedRoot: passed ({untrustedRoot})");
string reset = await ResetAfterHandshake(root, leaf);
Console.WriteLine($"RT-02 ResetAfterHandshake: passed ({reset})");

static X509Certificate2 ImportServerCertificate(byte[] pfx)
{
    try
    {
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.DefaultKeySet);
    }
    finally
    {
        CryptographicOperations.ZeroMemory(pfx);
    }
}

/// <summary>按指定撤销点执行一次回环交接，核对接收结果，并在释放作用域前排空任务。</summary>
static async Task<string> Exercise(RevocationPoint point, X509Certificate2 root, X509Certificate2 leaf)
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    CancellationToken stop = deadline.Token;
    using var scope = new TestScope();
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();

    var allowRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    Task<Received> upstream = Observe(listener, leaf, allowRead.Task, stop);
    Task<Handoff>? attempt = null;
    try
    {
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var client = new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(IPAddress.Loopback, port, stop);
        using var transport = new SslStream(client.GetStream());
        await AuthenticateClient(transport, "localhost", root, stop);

        var allowAdmission = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var admission = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowHandoff = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        attempt = RunAttempt(
            scope, transport, allowAdmission.Task, admission, allowHandoff.Task, stop);

        if (point == RevocationPoint.BeforeAdmission)
        {
            scope.Revoke();
        }
        allowAdmission.SetResult();
        bool admitted = await admission.Task.WaitAsync(stop);
        Check(admitted == (point != RevocationPoint.BeforeAdmission), "Unexpected admission");

        if (point == RevocationPoint.BeforeHandoff)
        {
            scope.Revoke();
        }
        allowHandoff.SetResult();
        Handoff actual = await attempt.WaitAsync(stop);

        // The observer is held before reading, so this revocation happens
        // after handing bytes to TLS and before observing them at the peer.
        if (point == RevocationPoint.AfterHandoff)
        {
            scope.Revoke();
        }
        Handoff expected = point switch
        {
            RevocationPoint.BeforeAdmission => Handoff.Rejected,
            RevocationPoint.BeforeHandoff => Handoff.CancelledBeforeTransport,
            RevocationPoint.AfterHandoff => Handoff.HandedToTransport,
            _ => throw new InvalidOperationException("Unknown scenario"),
        };
        Check(actual == expected, "Unexpected handoff outcome");
        byte[]? nextRequest = scope.Admit();
        if (nextRequest is not null)
        {
            CryptographicOperations.ZeroMemory(nextRequest);
            throw new InvalidOperationException("A new attempt received a revoked credential");
        }

        allowRead.SetResult();
        if (point == RevocationPoint.AfterHandoff)
        {
            // 先收齐并验证响应。部分 TLS 实现收到关闭通知后无法再写应用数据。
            byte[] response = new byte[TestScope.SampleResponse.Length];
            int count = await ReadMessage(transport, response, stop);
            Check(response.AsSpan(0, count).SequenceEqual(TestScope.SampleResponse),
                "Missing or invalid loopback response");
        }
        await transport.ShutdownAsync().WaitAsync(stop);
        Received observed = await upstream.WaitAsync(stop);
        Observation expectedObservation = point == RevocationPoint.AfterHandoff
            ? Observation.OneAuthenticatedRequest
            : Observation.NoRequest;
        Check(observed.Kind == expectedObservation, "Unexpected request at loopback upstream");
        return $"admitted={(admitted ? "yes" : "no")}, handoff={actual}, next-attempt=denied; {Describe(observed)}";
    }
    finally
    {
        // Cancel waiting work and join both tasks before releasing the scope.
        allowRead.TrySetResult();
        await deadline.CancelAsync();
        try
        {
            await Task.WhenAll(upstream, (Task?)attempt ?? Task.CompletedTask);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
        }
    }
}

/// <summary>在两个受控屏障之间检查撤销状态，完成或取消时清零请求副本。</summary>
static async Task<Handoff> RunAttempt(
    TestScope scope, SslStream transport, Task allowAdmission, TaskCompletionSource<bool> admission,
    Task allowHandoff, CancellationToken stop)
{
    await allowAdmission.WaitAsync(stop);
    byte[]? request = scope.Admit();
    admission.SetResult(request is not null);
    if (request is null)
    {
        return Handoff.Rejected;
    }

    try
    {
        await allowHandoff.WaitAsync(stop);
        if (scope.Revoked)
        {
            return Handoff.CancelledBeforeTransport;
        }

        await transport.WriteAsync(request, stop);
        return Handoff.HandedToTransport;
    }
    finally
    {
        CryptographicOperations.ZeroMemory(request);
    }
}

/// <summary>在原有截止时间内读取固定长度的合成消息，允许分片，遇到流结束则返回实际长度。</summary>
static async Task<int> ReadMessage(SslStream stream, Memory<byte> destination, CancellationToken stop)
{
    int total = 0;
    while (total < destination.Length)
    {
        int read = await stream.ReadAsync(destination.Slice(total), stop);
        if (read == 0)
        {
            break;
        }
        total += read;
    }
    return total;
}

/// <summary>
/// 核对合成请求并在关闭握手前应答，随后检查流结束以排除重复派发。握手结果与读取结果分开记录：
/// 握手完成后的连接异常不算握手失败。
/// </summary>
static async Task<Received> Observe(
    TcpListener listener, X509Certificate2 leaf, Task allowRead, CancellationToken stop,
    bool expectingNoRequest = false, TaskCompletionSource? handshakeDone = null)
{
    using TcpClient peer = await listener.AcceptTcpClientAsync(stop);
    using var stream = new SslStream(peer.GetStream());
    // The extra byte distinguishes a single request from duplicate dispatch.
    byte[] received = new byte[TestScope.SampleRequest.Length + 1];
    int length = 0;
    string? tls = null;
    try
    {
        await stream.AuthenticateAsServerAsync(
            new SslServerAuthenticationOptions { ServerCertificate = leaf }, stop);
        tls = stream.SslProtocol.ToString();
        handshakeDone?.TrySetResult();
        await allowRead.WaitAsync(stop);

        // 预期没有请求时只读一个字节。即使随后连接异常，也不能把部分请求误报成无请求。
        int expectedBytes = expectingNoRequest ? 1 : TestScope.SampleRequest.Length;
        length = await ReadMessage(stream, received.AsMemory(0, expectedBytes), stop);
        if (length == 0)
        {
            return new Received(Observation.NoRequest, tls, "end", 0, Authorization: false, Responded: false);
        }
        Check(!expectingNoRequest && received.AsSpan(0, length).SequenceEqual(TestScope.SampleRequest),
            "Unexpected request bytes at loopback upstream");
        bool authorization = received.AsSpan(0, length).IndexOf("\r\nAuthorization: "u8) >= 0;
        await stream.WriteAsync(TestScope.SampleResponse.ToArray(), stop);
        // 客户端收到 204 后才关闭写端。额外一个字节即可证明发生了多余派发。
        int extra = await stream.ReadAsync(received.AsMemory(length, 1), stop);
        Check(extra == 0, "Unexpected trailing request bytes at loopback upstream");
        return new Received(Observation.OneAuthenticatedRequest, tls, "end", length, authorization, Responded: true);
    }
    catch (Exception exception) when (
        expectingNoRequest && length == 0 && !stop.IsCancellationRequested &&
        exception is AuthenticationException or IOException or SocketException)
    {
        // TLS implementations can report the client's certificate rejection as an alert or EOF,
        // and in TLS 1.3 only after the server has completed its side of the handshake.
        string failure = $"failed({exception.GetType().Name})";
        return new Received(
            Observation.NoRequest, tls ?? failure, tls is null ? "none" : failure, 0,
            Authorization: false, Responded: false);
    }
    finally
    {
        CryptographicOperations.ZeroMemory(received);
    }
}

static Task AuthenticateClient(
    SslStream transport, string targetHost, X509Certificate2? root, CancellationToken stop)
{
    var chain = new X509ChainPolicy
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        RevocationMode = X509RevocationMode.NoCheck,
        DisableCertificateDownloads = true,
    };
    if (root is not null)
    {
        chain.CustomTrustStore.Add(root);
    }
    return transport.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
    {
        TargetHost = targetHost,
        CertificateChainPolicy = chain,
    }, stop);
}

static async Task<string> RejectHandshake(
    X509Certificate2 root, X509Certificate2 leaf, string scenario, bool trustRoot)
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    CancellationToken stop = deadline.Token;
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    var allowRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    Task<Received> upstream = Observe(listener, leaf, allowRead.Task, stop, expectingNoRequest: true);

    try
    {
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var client = new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(IPAddress.Loopback, port, stop);
        using var transport = new SslStream(client.GetStream());
        bool failed = false;
        try
        {
            await AuthenticateClient(
                transport, trustRoot ? "not-localhost" : "localhost", trustRoot ? root : null, stop);
        }
        catch (AuthenticationException)
        {
            failed = true;
        }

        Check(failed, $"TLS accepted the {scenario}");
        allowRead.SetResult();
        await transport.DisposeAsync();
        Received observed = await upstream.WaitAsync(stop);
        Check(observed.Kind == Observation.NoRequest,
            $"Loopback upstream received HTTP after {scenario} TLS rejection");
        return $"client-tls=rejected; {Describe(observed)}";
    }
    finally
    {
        allowRead.TrySetResult();
        await deadline.CancelAsync();
        try
        {
            await upstream;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
        }
    }
}

/// <summary>双方握手完成后由客户端复位连接，核对接收端记为读取失败，而不是握手失败。</summary>
static async Task<string> ResetAfterHandshake(X509Certificate2 root, X509Certificate2 leaf)
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    CancellationToken stop = deadline.Token;
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    var allowRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    var handshakeDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    Task<Received> upstream = Observe(
        listener, leaf, allowRead.Task, stop, expectingNoRequest: true, handshakeDone);

    try
    {
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var client = new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(IPAddress.Loopback, port, stop);
        using var transport = new SslStream(client.GetStream());
        await AuthenticateClient(transport, "localhost", root, stop);
        // 接收端失败时不会发出完成信号，先结束的任务会带出它的异常。
        await await Task.WhenAny(handshakeDone.Task, upstream).WaitAsync(stop);

        // 零延迟关闭发送 RST，不发送 TLS 关闭通知。
        client.Client.LingerState = new LingerOption(true, 0);
        client.Client.Close();
        allowRead.SetResult();
        Received observed = await upstream.WaitAsync(stop);
        Check(observed.Kind == Observation.NoRequest, "Loopback upstream received HTTP before the reset");
        Check(observed.Tls == nameof(SslProtocols.Tls12) || observed.Tls == nameof(SslProtocols.Tls13),
            "A completed handshake was reported as failed");
        Check(observed.Reading.StartsWith("failed(", StringComparison.Ordinal),
            "The reset was not reported as a failed read");
        return $"client-tls=completed, then reset; {Describe(observed)}";
    }
    finally
    {
        allowRead.TrySetResult();
        await deadline.CancelAsync();
        try
        {
            await upstream;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
        }
    }
}

static string Describe(Received r) =>
    $"receiver: tls={r.Tls}, reading={r.Reading}, requests={(r.Kind == Observation.OneAuthenticatedRequest ? 1 : 0)}, " +
    $"bytes={r.Bytes}, authorization={(r.Authorization ? "present" : "absent")}, " +
    $"response={(r.Responded ? "204" : "none")}";

static void Check(bool condition, string message)
{
    if (!condition)
    {
        throw new InvalidOperationException(message);
    }
}

enum RevocationPoint
{
    BeforeAdmission,
    BeforeHandoff,
    AfterHandoff,
}

enum Handoff
{
    Rejected,
    CancelledBeforeTransport,
    HandedToTransport,
}

enum Observation
{
    NoRequest,
    OneAuthenticatedRequest,
}

// What the loopback receiver saw: counts and outcomes only, never the bytes. Tls is the version
// once the server has completed the handshake. Reading is "none" if it has not, "end" after a
// regular end of the stream, and otherwise how it failed.
sealed record Received(Observation Kind, string Tls, string Reading, int Bytes, bool Authorization, bool Responded);

sealed class TestScope : IDisposable
{
    /// <summary>回环测试唯一允许的完整无正文响应。</summary>
    public static ReadOnlySpan<byte> SampleResponse =>
        "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"u8;

    public static ReadOnlySpan<byte> SampleRequest =>
        "POST /v1/test HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer synthetic-rt-02\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8;

    private byte[]? requestTemplate = SampleRequest.ToArray();

    private readonly object gate = new();

    public bool Revoked
    {
        get
        {
            lock (gate)
            {
                return requestTemplate is null;
            }
        }
    }

    public byte[]? Admit()
    {
        lock (gate)
        {
            return requestTemplate?.ToArray();
        }
    }

    public void Revoke()
    {
        byte[]? revokedRequest;
        lock (gate)
        {
            revokedRequest = requestTemplate;
            requestTemplate = null;
        }
        if (revokedRequest is not null)
        {
            CryptographicOperations.ZeroMemory(revokedRequest);
        }
    }

    public void Dispose() => Revoke();
}
