namespace WindowsFirewallManager.Models;

public sealed class FirewallRuleEnsureOptions
{
    public string ProgramPath { get; init; } = string.Empty;

    public string RuleName { get; init; } = string.Empty;

    public FirewallProtocolMode ProtocolMode { get; init; } = FirewallProtocolMode.Any;

    public FirewallPortMode PortMode { get; init; } = FirewallPortMode.All;

    public int? SinglePort { get; init; }

    public int? RangeStartPort { get; init; }

    public int? RangeEndPort { get; init; }
}
