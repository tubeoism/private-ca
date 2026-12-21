using System.Text;
using System.Text.RegularExpressions;
using PrivateCa.Core.Issuance;

namespace PrivateCa.Core.Registry;

public sealed record CsvError(int Line, string Message);

public sealed record CsvResult(IReadOnlyList<SubscriberInfo> Subscribers, IReadOnlyList<CsvError> Errors);

/// <summary>
/// Parses the staff list for pre-registration. Columns (header row required, any order):
/// email, full_name, org, org_unit (optional), tax_code (optional).
/// </summary>
public static partial class SubscriberCsv
{
    public const int MaxRows = 500;

    [GeneratedRegex(@"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")]
    private static partial Regex EmailRegex();

    [GeneratedRegex(@"^[0-9]{10}(-[0-9]{3})?$")]
    private static partial Regex TaxCodeRegex();

    public static CsvResult Parse(string text)
    {
        var errors = new List<CsvError>();
        var result = new List<SubscriberInfo>();
        var lines = ReadRecords(text.TrimStart('\uFEFF')).ToList();
        if (lines.Count == 0) return new([], [new(1, "The file is empty.")]);

        var header = lines[0].Fields.Select(h => h.Trim().ToLowerInvariant()).ToList();
        int Col(string n) => header.IndexOf(n);
        int iEmail = Col("email"), iName = Col("full_name"), iOrg = Col("org"), iOu = Col("org_unit"), iTax = Col("tax_code");
        if (iEmail < 0 || iName < 0 || iOrg < 0)
            return new([], [new(1, "The header must contain email, full_name and org.")]);
        if (lines.Count - 1 > MaxRows)
            return new([], [new(1, $"At most {MaxRows} rows per import.")]);

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (lineNo, f) in lines.Skip(1))
        {
            if (f.All(string.IsNullOrWhiteSpace)) continue;
            string Get(int i) => i >= 0 && i < f.Count ? f[i].Trim() : "";
            var email = Get(iEmail).ToLowerInvariant();
            var name = Get(iName);
            var org = Get(iOrg);
            var ou = Get(iOu);
            var tax = Get(iTax);

            var before = errors.Count;
            if (!EmailRegex().IsMatch(email)) errors.Add(new(lineNo, $"Invalid e-mail '{email}'."));
            else if (!seen.Add(email)) errors.Add(new(lineNo, $"Duplicate e-mail '{email}'."));
            if (name.Length is 0 or > 128) errors.Add(new(lineNo, "full_name is empty or longer than 128 characters."));
            if (org.Length is 0 or > 128) errors.Add(new(lineNo, "org is empty or longer than 128 characters."));
            if (ou.Length > 128) errors.Add(new(lineNo, "org_unit is longer than 128 characters."));
            if (tax.Length > 0 && !TaxCodeRegex().IsMatch(tax)) errors.Add(new(lineNo, $"tax_code '{tax}' must be 10 digits, optionally -NNN."));
            if (errors.Count == before)
                result.Add(new SubscriberInfo(email, name, org, ou.Length > 0 ? ou : null, tax.Length > 0 ? tax : null));
        }
        return new(result, errors);
    }

    /// <summary>RFC 4180 reader that also accepts ';' as a separator (Excel in some locales).</summary>
    private static IEnumerable<(int Line, List<string> Fields)> ReadRecords(string text)
    {
        var firstLineEnd = text.IndexOfAny(['\r', '\n']);
        var first = firstLineEnd < 0 ? text : text[..firstLineEnd];
        var sep = first.Count(c => c == ';') > first.Count(c => c == ',') ? ';' : ',';

        var fields = new List<string>();
        var sb = new StringBuilder();
        bool inQuotes = false;
        int line = 1, recordLine = 1;
        for (int i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"') { sb.Append('"'); i++; }
                    else inQuotes = false;
                }
                else { if (c == '\n') line++; sb.Append(c); }
                continue;
            }
            if (c == '"') inQuotes = true;
            else if (c == sep) { fields.Add(sb.ToString()); sb.Clear(); }
            else if (c is '\r' or '\n')
            {
                if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n') i++;
                fields.Add(sb.ToString()); sb.Clear();
                yield return (recordLine, fields);
                fields = [];
                line++; recordLine = line;
            }
            else sb.Append(c);
        }
        if (sb.Length > 0 || fields.Count > 0)
        {
            fields.Add(sb.ToString());
            yield return (recordLine, fields);
        }
    }
}
