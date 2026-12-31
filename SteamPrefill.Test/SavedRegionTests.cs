using Spectre.Console.Testing;
using SteamKit2;
using SteamPrefill.Handlers.Steam;
using SteamPrefill.Settings;
using Xunit;

namespace SteamPrefill.Test;

/// <summary>The region Steam gave the last sign-in only makes the next one faster, so a sign-in goes on without it.</summary>
[Collection("SteamAccountFile")]
public sealed class SavedRegionTests : IDisposable
{
    private static readonly string RegionPath = AppConfig.CachedCellIdPath;

    private readonly string? _original = File.Exists(RegionPath) ? File.ReadAllText(RegionPath) : null;

    public SavedRegionTests()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(RegionPath)!);
        File.Delete(RegionPath);
    }

    public void Dispose()
    {
        if (Directory.Exists(RegionPath))
        {
            Directory.Delete(RegionPath);
        }
        LogoutClearsStorageKeyTests.RestoreOrDelete(RegionPath, _original != null, _original);
    }

    [Fact]
    public void ARegionThatCannotBeReadLeavesOneLineAndLetsSteamPickOne()
    {
        // A folder at that path cannot be read as a file, also not by root.
        Directory.CreateDirectory(RegionPath);
        string reason = Assert.ThrowsAny<Exception>(() => File.ReadAllText(RegionPath)).Message;

        (uint region, string[] lines) = StartSession();

        Assert.Equal(0u, region);
        string line = Assert.Single(lines);
        Assert.Contains($"{RegionPath} : {reason}", line, StringComparison.Ordinal);
    }

    [Fact]
    public void AMissingRegionLeavesNoLine()
    {
        (uint region, string[] lines) = StartSession();

        Assert.Equal(0u, region);
        Assert.Empty(lines);
    }

    [Fact]
    public void ASavedRegionIsUsed()
    {
        File.WriteAllText(RegionPath, "66");

        (uint region, string[] lines) = StartSession();

        Assert.Equal(66u, region);
        Assert.Empty(lines);
    }

    private static (uint Region, string[] Lines) StartSession()
    {
        using var console = new TestConsole();
        // One log line stays one line.
        console.Profile.Width = 2000;
        using var session = new Steam3Session(console);
        var client = (SteamClient)DaemonReliabilityTests.PrivateField(session, "_steamClient").GetValue(session)!;
        return (client.Configuration.CellID, console.Lines.Where(line => line.Length > 0).ToArray());
    }
}
