using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using WindowsFirewallManager.Models;
using WindowsFirewallManager.Services;

namespace WindowsFirewallManager
{
    public partial class MainWindow : Window
    {
        private readonly FirewallRuleService _firewallRuleService = new FirewallRuleService();
        private readonly SemaphoreSlim _operationLock = new SemaphoreSlim(1, 1);

        private bool _isBusy;
        private string? _selectedProgramPath;
        private FirewallRuleCheckResult? _currentRuleResult;

        public MainWindow()
        {
            InitializeComponent();
            ExistingRulesListView.ItemsSource = Array.Empty<FirewallRuleItem>();
            UpdateActionButtonsEnabled();
            UpdatePortModeUi();
        }

        private async void BrowseButton_Click(object sender, RoutedEventArgs e)
        {
            var openFileDialog = new OpenFileDialog
            {
                Title = "방화벽 규칙을 확인할 exe 파일 선택",
                Filter = "실행 파일 (*.exe)|*.exe|모든 파일 (*.*)|*.*",
                CheckFileExists = true,
                Multiselect = false
            };

            if (openFileDialog.ShowDialog() != true)
            {
                return;
            }

            _selectedProgramPath = openFileDialog.FileName;
            SelectedPathTextBox.Text = _selectedProgramPath;

            if (string.IsNullOrWhiteSpace(RuleNameTextBox.Text) || string.Equals(RuleNameTextBox.Text.Trim(), "새 규칙", StringComparison.Ordinal))
            {
                RuleNameTextBox.Text = Path.GetFileNameWithoutExtension(_selectedProgramPath);
            }

            await LoadRuleStateAsync("선택한 exe의 방화벽 규칙을 확인했습니다.");
        }

        private async void RefreshButton_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(_selectedProgramPath))
            {
                UpdateStatus("먼저 exe 파일을 선택해 주세요.", true);
                return;
            }

            await LoadRuleStateAsync("현재 방화벽 규칙 상태를 다시 확인했습니다.");
        }

        private async void ApplyRuleButton_Click(object sender, RoutedEventArgs e)
        {
            var options = TryBuildEnsureOptions();
            if (options is null)
            {
                return;
            }

            await RunProtectedAsync(async () =>
            {
                var ensureResult = await _firewallRuleService.EnsureRulesAsync(options);
                _currentRuleResult = ensureResult.CheckResult;
                UpdateRuleUi(_currentRuleResult);
                UpdateStatus(CreateEnsureStatusMessage(ensureResult));
            });
        }

        private async void DeleteRuleButton_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(_selectedProgramPath))
            {
                UpdateStatus("먼저 exe 파일을 선택해 주세요.", true);
                return;
            }

            if (_currentRuleResult?.HasAnyRule != true)
            {
                UpdateStatus("삭제할 방화벽 규칙이 없습니다.", true);
                return;
            }

            var result = System.Windows.MessageBox.Show(
                "선택한 exe와 연결된 방화벽 규칙을 모두 삭제할까요?",
                "규칙 삭제",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);

            if (result != MessageBoxResult.Yes)
            {
                return;
            }

            await RunProtectedAsync(async () =>
            {
                var removedCount = await _firewallRuleService.DeleteRulesAsync(_selectedProgramPath);
                _currentRuleResult = await _firewallRuleService.GetRulesAsync(_selectedProgramPath);
                UpdateRuleUi(_currentRuleResult);
                UpdateStatus($"방화벽 규칙 삭제 완료: {removedCount}개");
            });
        }

        private void PortModeComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            UpdatePortModeUi();
        }

        private async Task LoadRuleStateAsync(string successMessage)
        {
            if (string.IsNullOrWhiteSpace(_selectedProgramPath))
            {
                return;
            }

            await RunProtectedAsync(async () =>
            {
                _currentRuleResult = await _firewallRuleService.GetRulesAsync(_selectedProgramPath);
                UpdateRuleUi(_currentRuleResult);
                UpdateStatus(successMessage);
            });
        }

        private async Task RunProtectedAsync(Func<Task> action)
        {
            await _operationLock.WaitAsync();

            try
            {
                SetBusyState(true);
                await action();
            }
            catch (Exception ex)
            {
                UpdateStatus(ex.Message, true);
            }
            finally
            {
                SetBusyState(false);
                _operationLock.Release();
            }
        }

        private FirewallRuleEnsureOptions? TryBuildEnsureOptions()
        {
            if (string.IsNullOrWhiteSpace(_selectedProgramPath))
            {
                UpdateStatus("먼저 exe 파일을 선택해 주세요.", true);
                return null;
            }

            var portMode = GetSelectedPortMode();
            var protocolMode = GetSelectedProtocolMode();

            if (portMode != FirewallPortMode.All && protocolMode == FirewallProtocolMode.Any)
            {
                UpdateStatus("단일 포트 또는 범위를 사용할 때는 TCP 또는 UDP를 선택해 주세요.", true);
                return null;
            }

            var ruleName = string.IsNullOrWhiteSpace(RuleNameTextBox.Text)
                ? Path.GetFileNameWithoutExtension(_selectedProgramPath)
                : RuleNameTextBox.Text.Trim();

            int? singlePort = null;
            int? rangeStartPort = null;
            int? rangeEndPort = null;

            if (portMode == FirewallPortMode.Single)
            {
                if (!int.TryParse(SinglePortTextBox.Text.Trim(), out var parsedSinglePort))
                {
                    UpdateStatus("단일 포트를 숫자로 입력해 주세요.", true);
                    return null;
                }

                singlePort = parsedSinglePort;
            }
            else if (portMode == FirewallPortMode.Range)
            {
                if (!int.TryParse(RangeStartPortTextBox.Text.Trim(), out var parsedRangeStartPort))
                {
                    UpdateStatus("시작 포트를 숫자로 입력해 주세요.", true);
                    return null;
                }

                if (!int.TryParse(RangeEndPortTextBox.Text.Trim(), out var parsedRangeEndPort))
                {
                    UpdateStatus("끝 포트를 숫자로 입력해 주세요.", true);
                    return null;
                }

                rangeStartPort = parsedRangeStartPort;
                rangeEndPort = parsedRangeEndPort;
            }

            return new FirewallRuleEnsureOptions
            {
                ProgramPath = _selectedProgramPath,
                RuleName = ruleName,
                ProtocolMode = protocolMode,
                PortMode = portMode,
                SinglePort = singlePort,
                RangeStartPort = rangeStartPort,
                RangeEndPort = rangeEndPort
            };
        }

        private FirewallPortMode GetSelectedPortMode()
        {
            var selectedTag = (PortModeComboBox.SelectedItem as ComboBoxItem)?.Tag?.ToString();

            if (string.Equals(selectedTag, "Single", StringComparison.Ordinal))
            {
                return FirewallPortMode.Single;
            }

            if (string.Equals(selectedTag, "Range", StringComparison.Ordinal))
            {
                return FirewallPortMode.Range;
            }

            return FirewallPortMode.All;
        }

        private FirewallProtocolMode GetSelectedProtocolMode()
        {
            var selectedTag = (ProtocolComboBox.SelectedItem as ComboBoxItem)?.Tag?.ToString();

            if (string.Equals(selectedTag, "Tcp", StringComparison.Ordinal))
            {
                return FirewallProtocolMode.Tcp;
            }

            if (string.Equals(selectedTag, "Udp", StringComparison.Ordinal))
            {
                return FirewallProtocolMode.Udp;
            }

            return FirewallProtocolMode.Any;
        }

        private void UpdatePortModeUi()
        {
            if (PortModeComboBox is null || SinglePortTextBox is null || RangeStartPortTextBox is null || RangeEndPortTextBox is null)
            {
                return;
            }

            var portMode = GetSelectedPortMode();

            SinglePortTextBox.IsEnabled = portMode == FirewallPortMode.Single;
            RangeStartPortTextBox.IsEnabled = portMode == FirewallPortMode.Range;
            RangeEndPortTextBox.IsEnabled = portMode == FirewallPortMode.Range;

            if (portMode != FirewallPortMode.Single)
            {
                SinglePortTextBox.Text = string.Empty;
            }

            if (portMode != FirewallPortMode.Range)
            {
                RangeStartPortTextBox.Text = string.Empty;
                RangeEndPortTextBox.Text = string.Empty;
            }
        }

        private void SetBusyState(bool isBusy)
        {
            _isBusy = isBusy;
            UpdateActionButtonsEnabled();
        }

        private void UpdateActionButtonsEnabled()
        {
            if (BrowseButton is null
                || RefreshButton is null
                || ApplyRuleButton is null
                || DeleteRuleButton is null
                || RuleNameTextBox is null
                || ProtocolComboBox is null
                || PortModeComboBox is null
                || SinglePortTextBox is null
                || RangeStartPortTextBox is null
                || RangeEndPortTextBox is null)
            {
                return;
            }

            var hasProgramPath = !string.IsNullOrWhiteSpace(_selectedProgramPath);

            BrowseButton.IsEnabled = !_isBusy;
            RefreshButton.IsEnabled = !_isBusy && hasProgramPath;
            ApplyRuleButton.IsEnabled = !_isBusy && hasProgramPath;
            DeleteRuleButton.IsEnabled = !_isBusy && hasProgramPath && (_currentRuleResult?.HasAnyRule ?? false);
            RuleNameTextBox.IsEnabled = !_isBusy;
            ProtocolComboBox.IsEnabled = !_isBusy;
            PortModeComboBox.IsEnabled = !_isBusy;
            SinglePortTextBox.IsEnabled = !_isBusy && GetSelectedPortMode() == FirewallPortMode.Single;
            RangeStartPortTextBox.IsEnabled = !_isBusy && GetSelectedPortMode() == FirewallPortMode.Range;
            RangeEndPortTextBox.IsEnabled = !_isBusy && GetSelectedPortMode() == FirewallPortMode.Range;
        }

        private void UpdateRuleUi(FirewallRuleCheckResult result)
        {
            ExistingRulesListView.ItemsSource = result.Rules;

            InboundRuleStateTextBlock.Text = result.HasInboundRule
                ? $"{result.InboundCount}개 규칙 발견"
                : "등록 없음";
            InboundRuleStateTextBlock.Foreground = result.HasInboundRule ? Brushes.SeaGreen : Brushes.DarkOrange;

            OutboundRuleStateTextBlock.Text = result.HasOutboundRule
                ? $"{result.OutboundCount}개 규칙 발견"
                : "등록 없음";
            OutboundRuleStateTextBlock.Foreground = result.HasOutboundRule ? Brushes.SeaGreen : Brushes.DarkOrange;

            if (result.HasInboundRule && result.HasOutboundRule)
            {
                OverallRuleStateTextBlock.Text = $"총 {result.Rules.Count}개 규칙";
            }
            else if (result.HasAnyRule)
            {
                OverallRuleStateTextBlock.Text = $"부분 등록 ({result.Rules.Count}개)";
            }
            else
            {
                OverallRuleStateTextBlock.Text = "등록된 규칙 없음";
            }

            WorkPlanTextBlock.Text = GetWorkPlanText(result);
        }

        private static string GetWorkPlanText(FirewallRuleCheckResult result)
        {
            if (!result.HasInboundRule && !result.HasOutboundRule)
            {
                return "인바운드와 아웃바운드 허용 규칙을 새로 등록합니다.";
            }

            if (result.HasInboundRule && result.HasOutboundRule)
            {
                return "기존 인바운드/아웃바운드 규칙을 현재 입력한 이름과 포트 설정으로 수정합니다.";
            }

            if (result.HasInboundRule)
            {
                return "인바운드 규칙은 수정하고, 누락된 아웃바운드 규칙은 새로 등록합니다.";
            }

            return "아웃바운드 규칙은 수정하고, 누락된 인바운드 규칙은 새로 등록합니다.";
        }

        private static string CreateEnsureStatusMessage(FirewallRuleEnsureResult ensureResult)
        {
            return $"방화벽 규칙 적용 완료: 수정 {ensureResult.UpdatedRuleCount}개, 신규 등록 {ensureResult.CreatedRuleCount}개";
        }

        private void UpdateStatus(string message, bool isError = false)
        {
            StatusMessageTextBlock.Text = $"{DateTime.Now:HH:mm:ss} - {message}";
            StatusMessageTextBlock.Foreground = isError ? Brushes.Firebrick : Brushes.DarkSlateGray;
        }

        private void ExistingRulesListView_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {

        }
    }
}
