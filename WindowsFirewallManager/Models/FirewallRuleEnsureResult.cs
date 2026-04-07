namespace WindowsFirewallManager.Models;

public sealed class FirewallRuleEnsureResult
{
    public FirewallRuleCheckResult CheckResult { get; init; } = new();

    public int UpdatedRuleCount { get; init; }

    public int CreatedRuleCount { get; init; }
}
