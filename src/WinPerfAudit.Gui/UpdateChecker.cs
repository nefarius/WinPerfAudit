using System.IO;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Text;
using WinPerfAudit.Core.Updates;

namespace WinPerfAudit.Gui;

internal static class UpdateChecker
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(1.5);
    private static readonly TimeSpan TotalTimeout = TimeSpan.FromSeconds(2);
    private const int MaxResponseBytes = 256 * 1024;

    private static readonly HttpClient Client = CreateClient();

    public static bool IsNetworkAvailable()
    {
        try
        {
            return NetworkInterface.GetIsNetworkAvailable();
        }
        catch (NetworkInformationException)
        {
            return false;
        }
    }

    public static async Task<ReleaseUpdateInfo?> CheckForUpdateAsync(
        string currentVersion,
        CancellationToken cancellationToken)
    {
        try
        {
            if (cancellationToken.IsCancellationRequested || !IsNetworkAvailable())
                return null;

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TotalTimeout);

            using var request = new HttpRequestMessage(HttpMethod.Get, ReleaseUpdateChecker.LatestReleaseApiUrl);
            request.Headers.TryAddWithoutValidation("User-Agent", $"WinPerfAudit-GUI/{currentVersion}");
            request.Headers.TryAddWithoutValidation("Accept", "application/vnd.github+json");
            request.Headers.TryAddWithoutValidation("X-GitHub-Api-Version", "2022-11-28");
            request.Headers.ConnectionClose = true;

            using var response = await Client.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                timeoutCts.Token);

            if (!response.IsSuccessStatusCode)
                return null;

            if (response.Content.Headers.ContentLength is long contentLength && contentLength > MaxResponseBytes)
                return null;

            string? json = await ReadBoundedUtf8Async(response.Content, timeoutCts.Token);
            if (json is null)
                return null;

            return ReleaseUpdateChecker.TryEvaluateGitHubRelease(json, currentVersion);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static HttpClient CreateClient()
    {
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = ConnectTimeout,
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(1),
            PooledConnectionLifetime = TimeSpan.FromSeconds(5),
            AllowAutoRedirect = true
        };

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TotalTimeout
        };
    }

    private static async Task<string?> ReadBoundedUtf8Async(HttpContent content, CancellationToken cancellationToken)
    {
        await using Stream stream = await content.ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream(capacity: 16 * 1024);
        var chunk = new byte[8192];
        int total = 0;

        while (true)
        {
            int read = await stream.ReadAsync(chunk.AsMemory(), cancellationToken);
            if (read == 0)
                break;

            total += read;
            if (total > MaxResponseBytes)
                return null;

            buffer.Write(chunk, 0, read);
        }

        return total == 0 ? null : Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }
}
