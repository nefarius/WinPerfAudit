using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinPerfAudit.Core.Updates;

public sealed record ReleaseUpdateInfo(
    string CurrentVersion,
    string LatestVersion,
    string ReleasesUrl);

public static class ReleaseUpdateChecker
{
    public const string LatestReleaseApiUrl =
        "https://api.github.com/repos/nefarius/WinPerfAudit/releases/latest";

    public const string DefaultReleasesUrl =
        "https://github.com/nefarius/WinPerfAudit/releases/latest";

    private const string AllowedReleasesPathPrefix = "/nefarius/WinPerfAudit/releases";
    private const string UnversionedFallback = "0.0.0-dev";

    public static bool IsNewerRelease(string? latestTag, string? currentVersion)
    {
        if (!TryParseVersion(latestTag, out Version latest, out bool latestIsPrerelease) || latestIsPrerelease)
            return false;

        if (string.IsNullOrWhiteSpace(currentVersion))
            return false;

        string current = currentVersion.Trim();
        if (string.Equals(current, UnversionedFallback, StringComparison.OrdinalIgnoreCase))
            return false;

        if (!TryParseVersion(current, out Version local, out bool localIsPrerelease))
            return false;

        if (local.Major == 0 && local.Minor == 0 && local.Build == 0 && local.Revision == 0)
            return false;

        int comparison = latest.CompareTo(local);
        if (comparison > 0)
            return true;

        return comparison == 0 && localIsPrerelease;
    }

    public static ReleaseUpdateInfo? TryEvaluateGitHubRelease(string? json, string? currentVersion)
    {
        if (string.IsNullOrWhiteSpace(json) || string.IsNullOrWhiteSpace(currentVersion))
            return null;

        GitHubReleaseDto? release;
        try
        {
            release = JsonSerializer.Deserialize(json, UpdateJsonContext.Default.GitHubReleaseDto);
        }
        catch (JsonException)
        {
            return null;
        }

        if (release is null || release.Draft || release.Prerelease)
            return null;

        if (!IsNewerRelease(release.TagName, currentVersion))
            return null;

        if (!TryParseVersion(release.TagName, out Version latest, out _))
            return null;

        return new ReleaseUpdateInfo(
            currentVersion.Trim(),
            FormatVersion(latest),
            ResolveReleasesUrl(release.HtmlUrl));
    }

    internal static string ResolveReleasesUrl(string? htmlUrl) =>
        TryGetAllowedReleasesUrl(htmlUrl, out string allowed) ? allowed : DefaultReleasesUrl;

    internal static bool TryGetAllowedReleasesUrl(string? url, out string allowed)
    {
        allowed = DefaultReleasesUrl;
        if (string.IsNullOrWhiteSpace(url))
            return false;

        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out Uri? uri))
            return false;

        if (uri.Scheme != Uri.UriSchemeHttps)
            return false;

        if (!string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase))
            return false;

        if (!string.IsNullOrEmpty(uri.UserInfo))
            return false;

        if (!uri.AbsolutePath.StartsWith(AllowedReleasesPathPrefix, StringComparison.OrdinalIgnoreCase))
            return false;

        allowed = uri.GetLeftPart(UriPartial.Path);
        return true;
    }

    private static bool TryParseVersion(string? value, out Version version, out bool isPrerelease)
    {
        version = new Version(0, 0, 0, 0);
        isPrerelease = false;
        if (string.IsNullOrWhiteSpace(value))
            return false;

        string text = value.Trim();
        if (text.StartsWith('v') || text.StartsWith('V'))
            text = text[1..];

        int plus = text.IndexOf('+', StringComparison.Ordinal);
        if (plus >= 0)
            text = text[..plus];

        int dash = text.IndexOf('-', StringComparison.Ordinal);
        if (dash >= 0)
        {
            isPrerelease = true;
            text = text[..dash];
        }

        if (string.IsNullOrWhiteSpace(text) || !Version.TryParse(text, out Version? parsed) || parsed is null)
            return false;

        version = Normalize(parsed);
        return true;
    }

    private static Version Normalize(Version version) =>
        new(version.Major, version.Minor, Math.Max(version.Build, 0), Math.Max(version.Revision, 0));

    private static string FormatVersion(Version version) =>
        version.Revision == 0
            ? $"{version.Major}.{version.Minor}.{version.Build}"
            : version.ToString();
}

internal sealed class GitHubReleaseDto
{
    public string? TagName { get; set; }
    public string? HtmlUrl { get; set; }
    public bool Draft { get; set; }
    public bool Prerelease { get; set; }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower)]
[JsonSerializable(typeof(GitHubReleaseDto))]
internal sealed partial class UpdateJsonContext : JsonSerializerContext;
