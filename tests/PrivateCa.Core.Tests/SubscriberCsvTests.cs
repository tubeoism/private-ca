using PrivateCa.Core.Registry;

namespace PrivateCa.Core.Tests;

public sealed class SubscriberCsvTests
{
    [Fact]
    public void Parses_comma_file_with_quotes_and_bom()
    {
        var csv = "\uFEFFemail,full_name,org,org_unit,tax_code\r\nA@Example.com,\"Tran, Van B\",Example Co,Finance,0100000000\r\nc@example.com,Le C,Example Co,,\r\n";
        var r = SubscriberCsv.Parse(csv);
        Assert.Empty(r.Errors);
        Assert.Equal(2, r.Subscribers.Count);
        Assert.Equal("a@example.com", r.Subscribers[0].Email);
        Assert.Equal("Tran, Van B", r.Subscribers[0].FullName);
        Assert.Null(r.Subscribers[1].OrgUnit);
        Assert.Null(r.Subscribers[1].TaxCode);
    }

    [Fact]
    public void Parses_semicolon_file_with_columns_in_any_order()
    {
        var r = SubscriberCsv.Parse("org;email;full_name\nExample Co;x@example.com;Pham X\n");
        Assert.Empty(r.Errors);
        Assert.Equal("Pham X", r.Subscribers.Single().FullName);
    }

    [Fact]
    public void Reports_errors_by_line()
    {
        var r = SubscriberCsv.Parse("email,full_name,org,tax_code\nbad-email,A,Org,\nok@example.com,B,Org,123\nok@example.com,C,Org,\n");
        Assert.Empty(r.Subscribers);
        Assert.Contains(r.Errors, e => e.Line == 2 && e.Message.Contains("Invalid e-mail"));
        Assert.Contains(r.Errors, e => e.Line == 3 && e.Message.Contains("tax_code"));
        Assert.Contains(r.Errors, e => e.Line == 4 && e.Message.Contains("Duplicate"));
    }

    [Fact]
    public void Requires_header_columns()
    {
        var r = SubscriberCsv.Parse("mail,name\nx@example.com,X\n");
        Assert.Single(r.Errors);
    }
}
