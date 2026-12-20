using WinPerfAudit.Core.Updates;
using Xunit;

namespace WinPerfAudit.Tests;

public sealed class ReleaseUpdateCheckerTests
{
    [Theory]
    [InlineData("v1.3.1", "1.3.0", true)]
    [InlineData("V1.4.0", "1.3.0", true)]
    [InlineData("1.3.0.1", "1.3.0", true)]
    [InlineData("v2.0.0", "1.9.9", true)]
    [InlineData("v1.3.0", "1.3.0", false)]
    [InlineData("1.3.0.0", "1.3.0", false)]
    [InlineData("v1.3.0", "1.3.0.0", false)]
    [InlineData("v1.2.9", "1.3.0", false)]
    [InlineData("v1.3.0", "1.3.1-alpha.0.1", false)]
    [InlineData("v1.4.0", "1.4.0-rc.1", true)]
    [InlineData("v1.3.0", "1.4.0-rc.1", false)]
    [InlineData("v1.3.0+abcdef", "1.3.0", false)]
    [InlineData("v1.3.1", "1.3.0+abcdef", true)]
    [InlineData("v1.3.0", "0.0.0-dev", false)]
    [InlineData("v1.3.0", "0.0.0-alpha.0.12", false)]
    [InlineData("v2.0.0-rc1", "1.3.0", false)]
    [InlineData("x2.0.0", "1.3.0", false)]
    [InlineData("v", "1.3.0", false)]
    [InlineData("", "1.3.0", false)]
    [InlineData(null, "1.3.0", false)]
    [InlineData("v1.3.1", null, false)]
    [InlineData("v1.3.1", "", false)]
    [InlineData("v1.3.1", "not-a-version", false)]
    public void IsNewerRelease_ComparesNormalizedNumericVersions(string? latestTag, string? currentVersion, bool expected)
    {
        Assert.Equal(expected, ReleaseUpdateChecker.IsNewerRelease(latestTag, currentVersion));
    }

    [Fact]
    public void TryEvaluateGitHubRelease_ReturnsUpdateForNewerStableRelease()
    {
        const string json = """
            {
              "tag_name": "v1.4.0",
              "html_url": "https://github.com/nefarius/WinPerfAudit/releases/tag/v1.4.0",
              "draft": false,
              "prerelease": false,
              "name": "WinPerfAudit v1.4.0"
            }
            """;

        ReleaseUpdateInfo? update = ReleaseUpdateChecker.TryEvaluateGitHubRelease(json, "1.3.0");

        Assert.NotNull(update);
        Assert.Equal("1.3.0", update.CurrentVersion);
        Assert.Equal("1.4.0", update.LatestVersion);
        Assert.Equal("https://github.com/nefarius/WinPerfAudit/releases/tag/v1.4.0", update.ReleasesUrl);
    }

    [Theory]
    [InlineData("""{"tag_name":"v1.4.0","html_url":"https://github.com/nefarius/WinPerfAudit/releases/tag/v1.4.0","draft":true,"prerelease":false}""")]
    [InlineData("""{"tag_name":"v1.4.0","html_url":"https://github.com/nefarius/WinPerfAudit/releases/tag/v1.4.0","draft":false,"prerelease":true}""")]
    [InlineData("""{"tag_name":"v1.3.0","html_url":"https://github.com/nefarius/WinPerfAudit/releases/tag/v1.3.0","draft":false,"prerelease":false}""")]
    [InlineData("""{"tag_name":"v1.2.0","html_url":"https://github.com/nefarius/WinPerfAudit/releases/tag/v1.2.0","draft":false,"prerelease":false}""")]
    [InlineData("""{"tag_name":"v1.4.0-rc1","html_url":"https://github.com/nefarius/WinPerfAudit/releases/tag/v1.4.0-rc1","draft":false,"prerelease":false}""")]
    [InlineData("not-json")]
    [InlineData("{")]
    [InlineData("")]
    [InlineData(null)]
    public void TryEvaluateGitHubRelease_IgnoresDraftPrereleaseEqualOlderAndMalformedPayloads(string? json)
    {
        Assert.Null(ReleaseUpdateChecker.TryEvaluateGitHubRelease(json, "1.3.0"));
    }

    [Theory]
    [InlineData("https://evil.example/nefarius/WinPerfAudit/releases/tag/v1.4.0")]
    [InlineData("http://github.com/nefarius/WinPerfAudit/releases/tag/v1.4.0")]
    [InlineData("https://github.com/other/WinPerfAudit/releases/tag/v1.4.0")]
    [InlineData("https://github.com/nefarius/OtherRepo/releases/tag/v1.4.0")]
    [InlineData("https://github.com/nefarius/WinPerfAudit")]
    [InlineData("https://user:pass@github.com/nefarius/WinPerfAudit/releases/tag/v1.4.0")]
    [InlineData("not a url")]
    [InlineData(null)]
    public void TryEvaluateGitHubRelease_FallsBackWhenHtmlUrlIsNotAnAllowedGitHubRelease(string? htmlUrl)
    {
        string json = $$"""
            {
              "tag_name": "v1.4.0",
              "html_url": {{ToJsonString(htmlUrl)}},
              "draft": false,
              "prerelease": false
            }
            """;

        ReleaseUpdateInfo? update = ReleaseUpdateChecker.TryEvaluateGitHubRelease(json, "1.3.0");

        Assert.NotNull(update);
        Assert.Equal(ReleaseUpdateChecker.DefaultReleasesUrl, update.ReleasesUrl);
    }

    [Fact]
    public void TryEvaluateGitHubRelease_AcceptsCanonicalLatestReleasesUrl()
    {
        const string json = """
            {
              "tag_name": "v1.4.0",
              "html_url": "https://github.com/nefarius/WinPerfAudit/releases/latest",
              "draft": false,
              "prerelease": false
            }
            """;

        ReleaseUpdateInfo? update = ReleaseUpdateChecker.TryEvaluateGitHubRelease(json, "1.3.0");

        Assert.NotNull(update);
        Assert.Equal("https://github.com/nefarius/WinPerfAudit/releases/latest", update.ReleasesUrl);
    }

    private static string ToJsonString(string? value) =>
        value is null ? "null" : $"\"{value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal)}\"";
}
