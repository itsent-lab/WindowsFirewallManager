namespace WindowsFirewallManager.Models;

public sealed class FirewallRuleItem
{
    public string Name { get; init; } = string.Empty;

    public string DirectionText { get; init; } = string.Empty;

    public string ProtocolText { get; init; } = string.Empty;

    public string LocalPortsText { get; init; } = string.Empty;

    public string ActionText { get; init; } = string.Empty;

    public string EnabledText { get; init; } = string.Empty;

    public string ProfilesText { get; init; } = string.Empty;

    public int Direction { get; init; }
}
