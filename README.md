# WindowsFirewallManager

특정 exe 파일에 연결된 Windows 방화벽 허용 규칙을 확인하고, 현재 입력한 규칙 이름 / 프로토콜 / 포트 조건으로 인바운드와 아웃바운드 규칙을 등록 또는 수정하는 .NET 8 WPF 유틸리티입니다.

## Overview

- exe 파일 선택 후 현재 규칙 상태 조회
- 인바운드 / 아웃바운드 규칙 개수 요약
- 전체 프로토콜 / TCP / UDP 선택
- 전체 포트 / 단일 포트 / 포트 범위 선택
- 기존 규칙 수정, 누락 규칙 신규 등록
- 선택한 exe에 연결된 규칙 일괄 삭제

## Target Project

- Solution: `WindowsFirewallManager.sln`
- Project: `WindowsFirewallManager\WindowsFirewallManager.csproj`
- Framework: `.NET 8`
- UI: `WPF`
- OutputType: `WinExe`

## Requirements

- Windows 환경
- 관리자 권한 실행
- Windows Defender 방화벽 사용 가능 환경

앱은 `WindowsFirewallManager\app.manifest`에서 `requireAdministrator`로 실행되도록 구성되어 있습니다.

## Important Notice

이 앱은 Windows 방화벽 정책을 직접 변경하므로 적용 또는 삭제 전에 대상 exe 경로와 규칙 조건을 확인해야 합니다.

- 규칙 적용 시 선택한 exe 경로와 연결된 기존 인바운드/아웃바운드 규칙도 현재 입력값으로 수정됩니다.
- 규칙 삭제 시 선택한 exe 경로와 연결된 규칙을 일괄 삭제합니다.
- 새로 생성하는 허용 규칙은 도메인/개인/공용 프로필 전체에 적용됩니다.
- 중요한 운영 환경에서는 현재 방화벽 정책을 백업한 뒤 사용하는 것을 권장합니다.

## How It Works

### Rule Lookup

Windows 방화벽 정책은 COM 인터페이스 `HNetCfg.FwPolicy2`를 통해 조회합니다.

- 선택한 exe 경로를 절대 경로로 정규화
- 규칙의 `ApplicationName`도 환경 변수 확장 후 경로 정규화
- 선택한 exe 경로와 정확히 일치하는 규칙만 목록에 표시
- 조회 결과를 인바운드 / 아웃바운드 상태 카드와 목록에 반영

### Rule Apply

규칙 등록 / 수정 시에는 인바운드와 아웃바운드 허용 규칙을 각각 보정합니다.

- 해당 방향 규칙이 있으면 현재 입력값으로 수정
- 해당 방향 규칙이 없으면 새 규칙 생성
- 규칙 이름 형식: `<규칙 이름> - Inbound|Outbound - TCP|UDP|All`
- 동작은 `허용`, 프로필은 `도메인/개인/공용`, 인터페이스는 `All` 기준으로 통일

### Protocol And Port Rules

- 전체 프로토콜은 포트를 `전체(*)`로 처리
- 단일 포트 / 포트 범위는 TCP 또는 UDP 선택이 필요
- 포트 범위는 `1 ~ 65535`만 허용
- 범위 입력 시 시작 포트가 끝 포트보다 클 수 없음

### Rule Delete

- 선택한 exe 경로와 연결된 규칙을 한 번에 삭제
- 삭제 전 사용자 확인 메시지 표시
- 삭제 후 즉시 다시 조회하여 상태 카드와 목록 갱신

## Features

### Main UI

- 선택한 exe 경로 표시
- 전체 / 인바운드 / 아웃바운드 상태 카드 표시
- 작업 계획 문구와 상태 메시지 표시
- 현재 등록 규칙 목록 표시

### Rule Settings

- 규칙 이름 직접 입력 가능
- 프로토콜: `전체`, `TCP`, `UDP`
- 포트 방식: `전체 포트`, `단일 포트`, `포트 범위`
- 포트 방식에 따라 입력 UI 자동 활성화 / 비활성화

### Safety Behavior

- exe 파일이 없거나 `.exe`가 아니면 오류 처리
- 작업 중 버튼과 입력 UI 비활성화
- 예외 발생 시 하단 상태 메시지에 즉시 표시

## Build

```powershell
dotnet build .\WindowsFirewallManager.sln
```

## Publish

Windows x64 self-contained 단일 실행 파일은 다음 명령으로 생성할 수 있습니다.

```powershell
dotnet publish .\WindowsFirewallManager\WindowsFirewallManager.csproj `
  --configuration Release `
  --runtime win-x64 `
  --self-contained true `
  -p:PublishSingleFile=true `
  -p:IncludeNativeLibrariesForSelfExtract=true
```

`v`로 시작하는 태그를 푸시하면 GitHub Actions가 실행 파일, ZIP 압축본, SHA-256 체크섬을 GitHub Release에 자동으로 등록합니다.

## Run Output

```text
WindowsFirewallManager\bin\Debug\net8.0-windows\WindowsFirewallManager.exe
```

## Project Structure

```text
WindowsFirewallManager/
  MainWindow.xaml
  MainWindow.xaml.cs
  app.manifest
  WindowsFirewallManager.csproj
  Models/
  Services/
```

핵심 파일:

- `WindowsFirewallManager\MainWindow.xaml`
- `WindowsFirewallManager\MainWindow.xaml.cs`
- `WindowsFirewallManager\Services\FirewallRuleService.cs`
- `WindowsFirewallManager\Models\FirewallRuleCheckResult.cs`
- `WindowsFirewallManager\Models\FirewallRuleEnsureOptions.cs`
- `WindowsFirewallManager\Models\FirewallRuleItem.cs`

## License

이 프로젝트는 [MIT License](LICENSE)로 배포됩니다.
