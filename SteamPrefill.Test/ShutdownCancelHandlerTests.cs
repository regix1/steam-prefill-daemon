using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Xunit;

namespace SteamPrefill.Test;

public sealed class ShutdownCancelHandlerTests
{
    private static readonly Regex GuardedCancelCall = new(
        @"\btry\s*\{[^{}]*\.Cancel\(\)[^{}]*\}\s*catch\s*(?:\([^)]*ObjectDisposedException[^)]*\)|\([^)]*\)\s*when\s*\([^)]*ObjectDisposedException[^)]*\))",
        RegexOptions.CultureInvariant);

    [Fact]
    public void ProgramCancelCalls_CatchObjectDisposedException()
    {
        string relativePath = Path.Combine("SteamPrefill", "Program.cs");
        string source = File.ReadAllText(FindSourceFile(relativePath));
        MatchCollection calls = Regex.Matches(source, @"\.Cancel\(\)", RegexOptions.CultureInvariant);
        MatchCollection guarded = GuardedCancelCall.Matches(source);
        string[] unguardedLines = calls
            .Where(call => !guarded.Any(match => call.Index >= match.Index && call.Index < match.Index + match.Length))
            .Select(call => $"{relativePath}:{source.AsSpan(0, call.Index).Count('\n') + 1}")
            .ToArray();

        Assert.True(calls.Count > 0, $"No .Cancel() call found in {relativePath}.");
        Assert.True(
            calls.Count == guarded.Count,
            $"Expected {calls.Count} guarded .Cancel() call(s) in {relativePath}, found {guarded.Count}; unguarded: {string.Join(", ", unguardedLines)}");
    }

    internal static string FindSourceFile(string relativePath)
    {
        for (DirectoryInfo? dir = new(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string candidate = Path.Combine(dir.FullName, relativePath);
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new FileNotFoundException($"Could not locate {relativePath} above {AppContext.BaseDirectory}.");
    }
}
