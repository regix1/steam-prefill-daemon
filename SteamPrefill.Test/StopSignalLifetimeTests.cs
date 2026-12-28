using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Xunit;

namespace SteamPrefill.Test;

public sealed class StopSignalLifetimeTests
{
    private static readonly Regex CommentPattern = new(
        @"//[^\r\n]*|/\*[\s\S]*?\*/",
        RegexOptions.CultureInvariant);

    private static readonly Regex StaticRegistrationField = new(
        @"\bstatic\s+(?:readonly\s+|volatile\s+)?(?:System\.Runtime\.InteropServices\.)?PosixSignalRegistration\??\s+(?<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;|\{\s*get;)",
        RegexOptions.CultureInvariant);

    private static readonly Regex RegistrationCreate = new(
        @"(?:System\.Runtime\.InteropServices\.)?PosixSignalRegistration\.Create\s*\(",
        RegexOptions.CultureInvariant);

    private static readonly Regex StaticFieldAssignment = new(
        @"^\s*(?:Program\.)?(?<name>[A-Za-z_][A-Za-z0-9_]*)\s*\??=\s*$",
        RegexOptions.CultureInvariant);

    private static readonly Regex StaticFieldExchange = new(
        @"^\s*Interlocked\.Exchange\s*\(\s*ref\s+(?:Program\.)?(?<name>[A-Za-z_][A-Za-z0-9_]*)\s*,\s*$",
        RegexOptions.CultureInvariant);

    [Fact]
    public void StopSignalRegistrationOutlivesMain()
    {
        string relativePath = Path.Combine("SteamPrefill", "Program.cs");
        string source = File.ReadAllText(ShutdownCancelHandlerTests.FindSourceFile(relativePath));
        string code = CommentPattern.Replace(source, match => Regex.Replace(match.Value, @"[^\r\n]", " "));
        HashSet<string> staticFields = StaticRegistrationField.Matches(code)
            .Select(match => match.Groups["name"].Value)
            .ToHashSet(StringComparer.Ordinal);
        MatchCollection creates = RegistrationCreate.Matches(code);

        Assert.True(creates.Count > 0, $"No PosixSignalRegistration.Create call found in {relativePath}.");

        var violations = new List<string>();
        foreach (Match create in creates)
        {
            int line = source.AsSpan(0, create.Index).Count('\n') + 1;
            int statementStart = code.LastIndexOfAny([';', '{', '}'], create.Index - 1) + 1;
            string prefix = code[statementStart..create.Index];
            Match target = StaticFieldAssignment.Match(prefix);
            if (!target.Success)
            {
                target = StaticFieldExchange.Match(prefix);
            }

            string fieldName = target.Success ? target.Groups["name"].Value : string.Empty;
            if (!target.Success || !staticFields.Contains(fieldName))
            {
                violations.Add($"{relativePath}:{line}: registration is not stored in a static field without using");
                continue;
            }

            if (Regex.IsMatch(code[create.Index..], $@"\b{Regex.Escape(fieldName)}\s*\??\.Dispose\s*\(", RegexOptions.CultureInvariant))
            {
                violations.Add($"{relativePath}:{line}: static field '{fieldName}' is disposed after creation");
            }
        }

        Assert.True(violations.Count == 0, string.Join("; ", violations));
    }
}
