using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using WindowsFirewallManager.Models;

namespace WindowsFirewallManager.Services;

public sealed class FirewallRuleService
{
    private const int AllowAction = 1;
    private const int InboundDirection = 1;
    private const int OutboundDirection = 2;
    private const int AllProfiles = int.MaxValue;
    private const int AnyProtocol = 256;
    private const int TcpProtocol = 6;
    private const int UdpProtocol = 17;

    public async Task<FirewallRuleCheckResult> GetRulesAsync(string programPath)
    {
        return await Task.Run(() => GetRules(NormalizeProgramPath(programPath)));
    }

    public async Task<FirewallRuleEnsureResult> EnsureRulesAsync(FirewallRuleEnsureOptions options)
    {
        return await Task.Run(() => EnsureRules(ValidateEnsureOptions(options)));
    }

    public async Task<int> DeleteRulesAsync(string programPath)
    {
        return await Task.Run(() => DeleteRules(NormalizeProgramPath(programPath)));
    }

    private static FirewallRuleCheckResult GetRules(string normalizedProgramPath)
    {
        object? firewallPolicy = null;

        try
        {
            firewallPolicy = CreateFirewallPolicy();
            return GetRules(((dynamic)firewallPolicy).Rules, normalizedProgramPath);
        }
        finally
        {
            ReleaseComObject(firewallPolicy);
        }
    }

    private static FirewallRuleEnsureResult EnsureRules(ValidatedEnsureOptions options)
    {
        object? firewallPolicy = null;
        List<object> matchingRules = new();

        try
        {
            firewallPolicy = CreateFirewallPolicy();
            dynamic policy = firewallPolicy;

            matchingRules = GetMatchingRules(policy.Rules, options.ProgramPath);

            var inboundResult = EnsureDirectionRules((object)policy.Rules, options, matchingRules, InboundDirection);
            var outboundResult = EnsureDirectionRules((object)policy.Rules, options, matchingRules, OutboundDirection);
            var refreshedRules = GetRules(policy.Rules, options.ProgramPath);

            return new FirewallRuleEnsureResult
            {
                CheckResult = refreshedRules,
                UpdatedRuleCount = inboundResult.updatedCount + outboundResult.updatedCount,
                CreatedRuleCount = inboundResult.createdCount + outboundResult.createdCount
            };
        }
        finally
        {
            ReleaseComObjects(matchingRules);
            ReleaseComObject(firewallPolicy);
        }
    }

    private static int DeleteRules(string normalizedProgramPath)
    {
        object? firewallPolicy = null;
        List<object> matchingRules = new();

        try
        {
            firewallPolicy = CreateFirewallPolicy();
            dynamic policy = firewallPolicy;
            matchingRules = GetMatchingRules(policy.Rules, normalizedProgramPath);

            var removedCount = 0;

            foreach (var rule in matchingRules)
            {
                var ruleName = (string?)((dynamic)rule).Name;
                if (string.IsNullOrWhiteSpace(ruleName))
                {
                    continue;
                }

                policy.Rules.Remove(ruleName);
                removedCount++;
            }

            return removedCount;
        }
        finally
        {
            ReleaseComObjects(matchingRules);
            ReleaseComObject(firewallPolicy);
        }
    }

    private static FirewallRuleCheckResult GetRules(dynamic rules, string normalizedProgramPath)
    {
        var items = new List<FirewallRuleItem>();

        foreach (var rule in rules)
        {
            try
            {
                if (!IsMatchingProgramPath((string?)rule.ApplicationName, normalizedProgramPath))
                {
                    continue;
                }

                var direction = Convert.ToInt32(rule.Direction);
                var action = Convert.ToInt32(rule.Action);
                var profiles = Convert.ToInt32(rule.Profiles);
                var enabled = Convert.ToBoolean(rule.Enabled);
                var protocol = Convert.ToInt32(rule.Protocol);
                var localPorts = ReadString(rule.LocalPorts);

                items.Add(new FirewallRuleItem
                {
                    Name = (string?)rule.Name ?? string.Empty,
                    Direction = direction,
                    DirectionText = GetDirectionText(direction),
                    ProtocolText = GetProtocolText(protocol),
                    LocalPortsText = GetLocalPortsText(protocol, localPorts),
                    ActionText = GetActionText(action),
                    EnabledText = enabled ? "사용" : "사용 안 함",
                    ProfilesText = GetProfilesText(profiles)
                });
            }
            finally
            {
                ReleaseComObject(rule);
            }
        }

        return new FirewallRuleCheckResult
        {
            ProgramPath = normalizedProgramPath,
            Rules = items
                .OrderBy(x => x.Direction)
                .ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
                .ToList()
        };
    }

    private static (int updatedCount, int createdCount) EnsureDirectionRules(
        object rulesObject,
        ValidatedEnsureOptions options,
        IReadOnlyList<object> matchingRules,
        int direction)
    {
        var directionRules = matchingRules
            .Where(x => GetDirection(x) == direction)
            .ToList();

        if (directionRules.Count > 0)
        {
            foreach (var rule in directionRules)
            {
                UpdateExistingRule(rule, options, direction);
            }

            return (directionRules.Count, 0);
        }

        object? newRule = null;

        try
        {
            newRule = CreateRule(options, direction);
            dynamic rules = rulesObject;
            rules.Add(newRule);
            return (0, 1);
        }
        finally
        {
            ReleaseComObject(newRule);
        }
    }

    private static List<object> GetMatchingRules(dynamic rules, string normalizedProgramPath)
    {
        var items = new List<object>();

        foreach (var rule in rules)
        {
            if (IsMatchingProgramPath((string?)rule.ApplicationName, normalizedProgramPath))
            {
                items.Add(rule);
            }
            else
            {
                ReleaseComObject(rule);
            }
        }

        return items;
    }

    private static void UpdateExistingRule(object rule, ValidatedEnsureOptions options, int direction)
    {
        dynamic existingRule = rule;
        existingRule.Name = BuildRuleName(options.RuleName, direction, options.Protocol);
        existingRule.ApplicationName = options.ProgramPath;
        existingRule.Enabled = true;
        existingRule.Action = AllowAction;
        existingRule.Direction = direction;
        existingRule.Profiles = AllProfiles;
        existingRule.Protocol = options.Protocol;
        existingRule.InterfaceTypes = "All";
        ApplyPortOptions(existingRule, options);
    }

    private static object CreateRule(ValidatedEnsureOptions options, int direction)
    {
        var ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule")
            ?? throw new InvalidOperationException("Windows 방화벽 규칙 객체를 생성하지 못했습니다.");

        var rule = Activator.CreateInstance(ruleType)
            ?? throw new InvalidOperationException("Windows 방화벽 규칙 인스턴스를 생성하지 못했습니다.");

        dynamic newRule = rule;
        newRule.Name = BuildRuleName(options.RuleName, direction, options.Protocol);
        newRule.Description = "WindowsFirewallManager에서 생성한 방화벽 규칙";
        newRule.ApplicationName = options.ProgramPath;
        newRule.Enabled = true;
        newRule.Action = AllowAction;
        newRule.Direction = direction;
        newRule.Profiles = AllProfiles;
        newRule.Protocol = options.Protocol;
        newRule.InterfaceTypes = "All";
        ApplyPortOptions(newRule, options);

        return rule;
    }

    private static void ApplyPortOptions(dynamic rule, ValidatedEnsureOptions options)
    {
        if (options.Protocol == AnyProtocol)
        {
            TrySetDynamicProperty(rule, "LocalPorts", "*");
            TrySetDynamicProperty(rule, "RemotePorts", "*");
            return;
        }

        rule.LocalPorts = options.LocalPorts ?? "*";
        TrySetDynamicProperty(rule, "RemotePorts", "*");
    }

    private static void TrySetDynamicProperty(dynamic rule, string propertyName, string value)
    {
        try
        {
            if (propertyName == "LocalPorts")
            {
                rule.LocalPorts = value;
                return;
            }

            if (propertyName == "RemotePorts")
            {
                rule.RemotePorts = value;
            }
        }
        catch
        {
        }
    }

    private static ValidatedEnsureOptions ValidateEnsureOptions(FirewallRuleEnsureOptions options)
    {
        if (options is null)
        {
            throw new InvalidOperationException("방화벽 규칙 옵션이 비어 있습니다.");
        }

        var programPath = NormalizeProgramPath(options.ProgramPath);
        var ruleName = string.IsNullOrWhiteSpace(options.RuleName)
            ? Path.GetFileNameWithoutExtension(programPath)
            : options.RuleName.Trim();

        if (string.IsNullOrWhiteSpace(ruleName))
        {
            throw new InvalidOperationException("규칙 이름을 입력해 주세요.");
        }

        var protocol = GetProtocolNumber(options.ProtocolMode);
        string? localPorts = null;

        if (options.PortMode == FirewallPortMode.Single)
        {
            if (protocol == AnyProtocol)
            {
                throw new InvalidOperationException("단일 포트를 사용할 때는 TCP 또는 UDP를 선택해 주세요.");
            }

            var port = ValidatePort(options.SinglePort, "단일 포트");
            localPorts = port.ToString(CultureInfo.InvariantCulture);
        }
        else if (options.PortMode == FirewallPortMode.Range)
        {
            if (protocol == AnyProtocol)
            {
                throw new InvalidOperationException("포트 범위를 사용할 때는 TCP 또는 UDP를 선택해 주세요.");
            }

            var startPort = ValidatePort(options.RangeStartPort, "시작 포트");
            var endPort = ValidatePort(options.RangeEndPort, "끝 포트");

            if (startPort > endPort)
            {
                throw new InvalidOperationException("포트 범위는 시작 포트가 끝 포트보다 클 수 없습니다.");
            }

            localPorts = $"{startPort}-{endPort}";
        }

        return new ValidatedEnsureOptions
        {
            ProgramPath = programPath,
            RuleName = ruleName,
            Protocol = protocol,
            LocalPorts = localPorts
        };
    }

    private static int GetProtocolNumber(FirewallProtocolMode protocolMode)
    {
        if (protocolMode == FirewallProtocolMode.Tcp)
        {
            return TcpProtocol;
        }

        if (protocolMode == FirewallProtocolMode.Udp)
        {
            return UdpProtocol;
        }

        return AnyProtocol;
    }

    private static int ValidatePort(int? port, string label)
    {
        if (!port.HasValue)
        {
            throw new InvalidOperationException($"{label}를 입력해 주세요.");
        }

        if (port.Value is < 1 or > 65535)
        {
            throw new InvalidOperationException($"{label}는 1~65535 범위여야 합니다.");
        }

        return port.Value;
    }

    private static object CreateFirewallPolicy()
    {
        var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
            ?? throw new InvalidOperationException("Windows 방화벽 정책 객체를 찾지 못했습니다.");

        return Activator.CreateInstance(policyType)
            ?? throw new InvalidOperationException("Windows 방화벽 정책 인스턴스를 생성하지 못했습니다.");
    }

    private static string NormalizeProgramPath(string programPath)
    {
        if (string.IsNullOrWhiteSpace(programPath))
        {
            throw new InvalidOperationException("exe 파일 경로가 선택되지 않았습니다.");
        }

        var normalizedPath = Path.GetFullPath(programPath.Trim().Trim('"'));

        if (!File.Exists(normalizedPath))
        {
            throw new FileNotFoundException("선택한 exe 파일을 찾지 못했습니다.", normalizedPath);
        }

        if (!string.Equals(Path.GetExtension(normalizedPath), ".exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("exe 파일만 선택할 수 있습니다.");
        }

        return normalizedPath;
    }

    private static bool IsMatchingProgramPath(string? ruleProgramPath, string normalizedProgramPath)
    {
        if (string.IsNullOrWhiteSpace(ruleProgramPath))
        {
            return false;
        }

        var normalizedRulePath = TryNormalizeRuleProgramPath(ruleProgramPath);
        return string.Equals(normalizedRulePath, normalizedProgramPath, StringComparison.OrdinalIgnoreCase);
    }

    private static string TryNormalizeRuleProgramPath(string ruleProgramPath)
    {
        var value = Environment.ExpandEnvironmentVariables(ruleProgramPath.Trim().Trim('"'));

        try
        {
            return Path.GetFullPath(value);
        }
        catch
        {
            return value;
        }
    }

    private static int GetDirection(object rule)
    {
        return Convert.ToInt32(((dynamic)rule).Direction);
    }

    private static string BuildRuleName(string baseRuleName, int direction, int protocol)
    {
        var directionText = direction == InboundDirection ? "Inbound" : "Outbound";
        var protocolText = protocol == TcpProtocol ? "TCP" : protocol == UdpProtocol ? "UDP" : "All";
        return $"{baseRuleName} - {directionText} - {protocolText}";
    }

    private static string GetDirectionText(int direction)
    {
        if (direction == InboundDirection)
        {
            return "인바운드";
        }

        if (direction == OutboundDirection)
        {
            return "아웃바운드";
        }

        return $"기타 ({direction})";
    }

    private static string GetActionText(int action)
    {
        return action == AllowAction ? "허용" : "차단";
    }

    private static string GetProfilesText(int profiles)
    {
        if (profiles == AllProfiles)
        {
            return "도메인, 개인, 공용";
        }

        var names = new List<string>();

        if ((profiles & 1) == 1)
        {
            names.Add("도메인");
        }

        if ((profiles & 2) == 2)
        {
            names.Add("개인");
        }

        if ((profiles & 4) == 4)
        {
            names.Add("공용");
        }

        return names.Count == 0 ? "지정 안 됨" : string.Join(", ", names);
    }

    private static string GetProtocolText(int protocol)
    {
        if (protocol == TcpProtocol)
        {
            return "TCP";
        }

        if (protocol == UdpProtocol)
        {
            return "UDP";
        }

        if (protocol == AnyProtocol)
        {
            return "전체";
        }

        return protocol.ToString(CultureInfo.InvariantCulture);
    }

    private static string GetLocalPortsText(int protocol, string? localPorts)
    {
        if (protocol == AnyProtocol)
        {
            return "전체";
        }

        if (string.IsNullOrWhiteSpace(localPorts) || string.Equals(localPorts, "*", StringComparison.Ordinal))
        {
            return "전체";
        }

        return localPorts;
    }

    private static string? ReadString(dynamic value)
    {
        if (value is null)
        {
            return null;
        }

        return value as string ?? Convert.ToString(value, CultureInfo.InvariantCulture);
    }

    private static void ReleaseComObjects(IEnumerable<object> values)
    {
        foreach (var value in values)
        {
            ReleaseComObject(value);
        }
    }

    private static void ReleaseComObject(object? value)
    {
        if (value != null && Marshal.IsComObject(value))
        {
            Marshal.FinalReleaseComObject(value);
        }
    }

    private sealed class ValidatedEnsureOptions
    {
        public string ProgramPath { get; init; } = string.Empty;

        public string RuleName { get; init; } = string.Empty;

        public int Protocol { get; init; }

        public string? LocalPorts { get; init; }
    }
}
