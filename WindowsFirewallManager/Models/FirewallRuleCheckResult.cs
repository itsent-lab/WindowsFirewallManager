using System.Linq;

namespace WindowsFirewallManager.Models;

public sealed class FirewallRuleCheckResult
{
    public string ProgramPath { get; init; } = string.Empty;

    public IReadOnlyList<FirewallRuleItem> Rules { get; init; } = Array.Empty<FirewallRuleItem>();

    public int InboundCount => Rules.Count(x => x.Direction == 1);

    public int OutboundCount => Rules.Count(x => x.Direction == 2);

    public bool HasInboundRule => InboundCount > 0;

    public bool HasOutboundRule => OutboundCount > 0;

    public bool HasAnyRule => Rules.Count > 0;
}
