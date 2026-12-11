param(
    [ValidateSet("01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14", "15", "16")]
    [string]$Scene
)

$ErrorActionPreference = "Stop"
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..\..")).Path
Set-Location -LiteralPath $repo
$env:PYTHONIOENCODING = "utf-8"
function prompt { "FA> " }

function Write-Section([string]$title, [string]$source) {
    Write-Host ""
    Write-Host ("=" * 100) -ForegroundColor DarkGray
    Write-Host $title -ForegroundColor Cyan
    Write-Host "数据源：$source" -ForegroundColor DarkGray
    Write-Host ("=" * 100) -ForegroundColor DarkGray
    Write-Host ""
}

function Show-Scene01 {
    Write-Section "01 固件身份与 SHA-256" "data/firmware/ 只读固件目录"
    $targets = @(
        "data\firmware\DCS-960L_REVA_FIRMWARE_1.07.102.zip",
        "data\firmware\2021.07.21-16.18_DIR_825E_RT8197F_3.0.3_release.bin",
        "data\firmware\US_AC15V1.0BR_V15.03.05.18_multi_TD01.zip"
    )
    foreach ($target in $targets) {
        $item = Get-Item -LiteralPath $target
        [pscustomobject]@{
            Firmware = $item.Name
            MiB      = [math]::Round($item.Length / 1MB, 2)
            SHA256   = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
        } | Format-List
    }
}

function Show-Scene02 {
    Write-Section "02 固件解包结果" "materials/firmae/unpack_R3.json"
    $unpack = Get-Content -LiteralPath "materials\firmae\unpack_R3.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    $rootfsNames = $unpack.filesystem_paths |
        ForEach-Object { ($_ -split "/")[-1] } |
        Select-Object -Unique
    [pscustomobject]@{
        Firmware       = ($unpack.image_path -split "/")[-1]
        UnpackOK       = $unpack.ok
        FileCount      = $unpack.file_count
        Components     = $unpack.components -join " + "
        FilesystemDirs = $rootfsNames -join ", "
        Error          = $unpack.error
    } | Format-List
}

function Show-Scene03 {
    Write-Section "03 FirmAE/QEMU 影子设备运行状态" "materials/runtime-probes/R3/negative-01/S1-status.json"
    $status = Get-Content -LiteralPath "materials\runtime-probes\R3\negative-01\S1-status.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    [pscustomobject]@{
        Status                 = $status.status
        Verdict                = $status.decision
        InstrumentationBlocked = $status.instrumentation_blocked
        Environment            = $status.runtime.environment
        LanTap                 = $status.runtime.lan_tap
        LanGuest               = $status.runtime.lan_guest
        WanTap                 = $status.runtime.wan_tap
        WanGuest               = $status.runtime.wan_guest
        CaptureSeconds         = $status.runtime.wan_capture_seconds
        FramesFromDevice       = $status.runtime.wan_frames_from_device
        FramesToDevice         = $status.runtime.wan_frames_to_device
    } | Format-List
}

function Show-Scene04 {
    Write-Section "04 九项负向探针结果" "materials/runtime-probes/R3/negative-01/S1-status.json"
    $status = Get-Content -LiteralPath "materials\runtime-probes\R3\negative-01\S1-status.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    $status.outcomes | Format-List
    $status.findings |
        Select-Object check_code, status, level, reason |
        Format-List
}

function Show-Scene05 {
    Write-Section "05 DIR-825E 默认口令 E1 证据" "S1-status.json + c5-auth/raw/http/credentials.json"
    $status = Get-Content -LiteralPath "materials\runtime-probes\R3\negative-01\S1-status.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    $raw = Get-Content -LiteralPath "materials\runtime-probes\R3\negative-01\c5-auth\raw\http\credentials.json" -Raw -Encoding UTF8 | ConvertFrom-Json

    Write-Host "核验摘要" -ForegroundColor Yellow
    $status.auth_probe | Format-List

    Write-Host "POST /jsonrpc 运行记录" -ForegroundColor Yellow
    $raw.attempts |
        Where-Object { $_.url -match "/jsonrpc$" } |
        Select-Object status,
            @{N = "AuthChallenge"; E = {
                if ($_.headers."anweb-authenticate") { "Digest challenge" } else { "-" }
            }},
            @{N = "LoginState"; E = {
                $cookie = [string]$_.headers."set-cookie"
                if ($cookie -match "user_login=admin") { "user_login=admin" } else { "-" }
            }} |
        Format-Table -Wrap -AutoSize
}

function Show-Scene06 {
    Write-Section "06 DCS-960L 证据与最终判定" "materials/shadownet/runs/dcs-runtime/"
    $evidence = Get-Content -LiteralPath "materials\shadownet\runs\dcs-runtime\evidence.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    $decision = Get-Content -LiteralPath "materials\shadownet\runs\dcs-runtime\decision.json" -Raw -Encoding UTF8 | ConvertFrom-Json

    $evidence |
        Select-Object id, level, check_code, raw_ref |
        Format-Table -Wrap -AutoSize

    Write-Host "最终判定" -ForegroundColor Yellow
    [pscustomobject]@{
        Firmware   = $decision.firmware_id
        Verdict    = $decision.verdict
        Confidence = $decision.confidence
        Exposure   = $decision.exposure
        Evidence   = $evidence.Count
        E1         = @($evidence | Where-Object level -eq "E1").Count
        E2         = @($evidence | Where-Object level -eq "E2").Count
        E3         = @($evidence | Where-Object level -eq "E3").Count
    } | Format-List
}

function Show-Scene07 {
    Write-Section "07 MaaS 真实调用与引用守卫" "R3 ai-review.json + ai-review-trace.jsonl"
    $review = Get-Content -LiteralPath "materials\runtime-probes\R3\negative-01\ai-review.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    $trace = Get-Content -LiteralPath "materials\runtime-probes\R3\negative-01\ai-review-trace.jsonl" -Raw -Encoding UTF8 | ConvertFrom-Json

    $review |
        Select-Object evidence_id, decision, grounded_quote, confidence, accepted,
            model, prompt_version, latency_ms |
        Format-List

    Write-Host "脱敏 trace（确认真实调用链）" -ForegroundColor Yellow
    $trace |
        Select-Object request_id, decision, accepted, input_sha256,
            grounded_quote_sha256, prompt_version |
        Format-List
}

function Show-Scene08 {
    Write-Section "08 准入契约与 manifest 校验" "materials/contracts/dcs-runtime/"
    Get-ChildItem -LiteralPath "materials\contracts\dcs-runtime" -File |
        Select-Object Name, Length |
        Format-Table -AutoSize

    @'
from pathlib import Path
from src.contract import verify_manifest

root = Path("materials/contracts/dcs-runtime")
lines = [line for line in (root / "manifest.sha256").read_text(encoding="utf-8").splitlines() if line.strip()]
print(f"manifest_ok = {verify_manifest(root)}")
print(f"hashes_verified = {len(lines)}/{len(lines)}")
for line in lines:
    digest, name = line.split("  ", 1)
    print(f"OK  {name}  {digest[:16]}...")
'@ | & ".\.venv\Scripts\python.exe" -

    $admission = Get-Content -LiteralPath "materials\contracts\dcs-runtime\admission.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    [pscustomobject]@{
        ContractID       = $admission.contract_id
        Scenario         = $admission.scenario
        ApprovalStatus   = $admission.approval_status
        Verdict          = $admission.decision.verdict
        FirmwareSHA256   = $admission.firmware.sha256
    } | Format-List
}

function Show-Scene09 {
    Write-Section "09 校园与企业场景差异" "materials/shadownet/scenario-compare.md"
    Get-Content -LiteralPath "materials\shadownet\scenario-compare.md" -Encoding UTF8 |
        Where-Object {
            $_ -match "^\| 场景 " -or
            $_ -match "^\| 配置档位" -or
            $_ -match "^\| 出向默认动作" -or
            $_ -match "^\| 入向默认动作" -or
            $_ -match "^\| 未登记域名处置" -or
            $_ -match "^\| 判定依据" -or
            $_ -match "^\| 放行规则" -or
            $_ -match "^共 17 个维度"
        }
    Write-Host ""
    Write-Host "口径：表中场景差异来自 stub 自测运行，不写成物理设备结论。" -ForegroundColor Yellow
}

function Show-Scene10 {
    Write-Section "10 同族影响面评测" "materials/family/eval.json"
    $result = Get-Content -LiteralPath "materials\family\eval.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    [pscustomobject]@{
        Firmware       = $result.corpus.firmware
        Families       = $result.corpus.families
        PositivePairs  = $result.full.pairs_positive
        NegativePairs  = $result.full.pairs_negative
        ConfirmedHit   = $result.full.confusion.confirmed.tp
        ConfirmedFP    = $result.full.confusion.confirmed.fp
        LikelyHit      = $result.full.confusion.likely.tp
        LikelyFP       = $result.full.confusion.likely.fp
        Recall         = "{0:P1}" -f $result.full.recall
        Provenance     = "{0:P1}" -f $result.full.provenance_coverage
        CrossFamilyFP  = "{0:P1}" -f $result.full.cross_family_fp_rate
    } | Format-List
    Write-Host "口径：很可能档命中 6 例，样本量为 n=6；结论用于优先复测，不替代单台设备实测。" -ForegroundColor Yellow
}

function Show-Scene11 {
    Write-Section "11 端到端运行产物" "materials/shadownet/runs/dcs-runtime/"
    $run = Get-Content -LiteralPath "materials\shadownet\runs\dcs-runtime\run.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    [pscustomobject]@{
        RunID             = $run.run_id
        Executed          = $run.executed
        Scenario          = $run.scenario
        Profile           = $run.profile
        EvidenceEligible  = $run.evidence_eligible
        PlanCommands      = $run.plan_commands
        Packets           = $run.flow_stats.packets
        Flows             = $run.flow_stats.flows
        DomainFlows       = $run.flow_stats.with_domain
        Evidence          = $run.evidence
        PolicyRules       = $run.policy_rules
        Verdict           = $run.decision.verdict
    } | Format-List

    Get-ChildItem -LiteralPath "materials\shadownet\runs\dcs-runtime" -File |
        Select-Object Name, Length |
        Format-Table -AutoSize
}

function Show-Scene12 {
    Write-Section "12 复杂场景矩阵与 P0 运行回执" "materials/scenarios/p0-runtime-coverage.json"
    $coverage = Get-Content -LiteralPath "materials\scenarios\p0-runtime-coverage.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    [pscustomobject]@{
        CoverageSatisfied = $coverage.status.coverage_satisfied
        RequiredCards     = $coverage.status.required_card_ids.Count
        ValidExecuted     = $coverage.status.valid_executed_card_ids.Count
        InvalidReceipts   = $coverage.status.invalid_receipts.Count
        MissingCards      = $coverage.status.missing_card_ids.Count
    } | Format-List

    $coverage.receipts.PSObject.Properties |
        ForEach-Object {
            [pscustomobject]@{
                Card            = $_.Name
                ExecutionStatus = $_.Value.execution_status
                RunID           = $_.Value.run_id
                Assertions      = @($_.Value.assertion_results.PSObject.Properties).Count
            }
        } |
        Format-Table -Wrap -AutoSize

    Write-Host "11 张风险场景卡" -ForegroundColor Yellow
    Get-ChildItem -LiteralPath "configs\scenarios\cards" -File |
        Select-Object Name |
        Format-Table -AutoSize
}

function Show-Scene13 {
    Write-Section "13 DNS / NTP / WAN 故障窗口" "materials/shadownet/runs/"
    $dns = Get-Content -LiteralPath "materials\shadownet\runs\dcs-p1-dns-faults-20261210c\run.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    $ntp = Get-Content -LiteralPath "materials\shadownet\runs\dcs-p1-ntp-faults-20261210c\run.json" -Raw -Encoding UTF8 | ConvertFrom-Json

    Write-Host "DNS 设备源窗口" -ForegroundColor Yellow
    $dns.cases |
        Select-Object name, status, device_dns_queries,
            device_tcp80_packets, device_tcp443_packets, device_ntp123_packets,
            @{N = "direct_targets"; E = { $_.direct_targets -join ", " } } |
        Format-Table -Wrap -AutoSize

    Write-Host "NTP 四阶段窗口" -ForegroundColor Yellow
    $ntp.phases.PSObject.Properties |
        ForEach-Object {
            [pscustomobject]@{
                Phase     = $_.Name
                Requests  = $_.Value.ntp.requests
                Responses = $_.Value.ntp.responses
                Dropped   = $_.Value.ntp.dropped
                ClockDelta = $_.Value.device_time.observed_delta_s
            }
        } |
        Format-Table -AutoSize

    [pscustomobject]@{
        NTPStatus                    = $ntp.status
        OffsetApplied                = $ntp.time_fault_checks.offset_applied
        RecoveryResponseObserved     = $ntp.time_fault_checks.recovery_ntp_response_observed
        NoEndpointExpansion          = $ntp.comparison.no_endpoint_expansion
        NoExternalExpansion          = $ntp.comparison.no_external_expansion
        NoPolicyExpansion            = $ntp.comparison.no_policy_expansion
    } | Format-List

    Write-Host "WAN 中断恢复摘要" -ForegroundColor Yellow
    $wan = Get-Content -LiteralPath "materials\shadownet\runs\dcs-p1-wan-recovery-20261210b\run.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    [pscustomobject]@{
        Status                   = $wan.status
        PreOutagePostSeconds     = "$($wan.window.pre_s)/$($wan.window.outage_s)/$($wan.window.post_s)"
        NoEndpointExpansion      = $wan.comparison.no_endpoint_expansion
        NoExternalExpansion      = $wan.comparison.no_external_expansion
        NoProtocolExpansion      = $wan.comparison.no_protocol_expansion
        NoPortExpansion          = $wan.comparison.no_port_expansion
        NoPolicyExpansion        = $wan.comparison.no_policy_expansion
    } | Format-List
}

function Show-Scene14 {
    Write-Section "14 三设备三轮重置与策略共识" "materials/shadownet/stability/"
    $reports = @(
        "materials\shadownet\stability\dcs-960l-reset-360-c5\stability.json",
        "materials\shadownet\stability\dir825e-reset-360-c5\stability.json",
        "materials\shadownet\stability\dir868l-reset-360-c5\stability.json"
    )
    $reports |
        ForEach-Object {
            $result = Get-Content -LiteralPath $_ -Raw -Encoding UTF8 | ConvertFrom-Json
            [pscustomobject]@{
                RunIds                  = $result.run_ids -join ", "
                Runs                    = @($result.run_ids).Count
                Stable                  = $result.stable
                EndpointJaccard         = $result.endpoint_jaccard
                MinimumPolicyJaccard    = $result.minimum_policy_jaccard
                MaximumNewEndpointRatio = $result.maximum_new_endpoint_ratio
                MaxChangedRuleCount     = $result.maximum_changed_rule_count
            }
        } |
        Format-Table -AutoSize

    Get-ChildItem -LiteralPath "materials\shadownet\policy-consensus" -Recurse -Filter "policy.json" |
        Select-Object FullName, Length |
        Format-Table -Wrap -AutoSize
}

function Show-Scene15 {
    Write-Section "15 身份与投毒回归" "materials/poison/regression.md"
    Get-Content -LiteralPath "materials\poison\regression.md" -Encoding UTF8
}

function Show-Scene16 {
    Write-Section "16 华为云部署架构" "materials/ppt/入网体检-作品介绍-v2/assets/architecture.png"
    $image = (Resolve-Path -LiteralPath "materials\ppt\入网体检-作品介绍-v2\assets\architecture.png").Path
    Write-Host "已打开系统总体架构图，请全屏显示后截图。" -ForegroundColor Yellow
    Write-Host $image -ForegroundColor DarkGray
    Start-Process -FilePath $image
}

function Invoke-Scene([string]$number) {
    switch ($number) {
        "01" { Show-Scene01 }
        "02" { Show-Scene02 }
        "03" { Show-Scene03 }
        "04" { Show-Scene04 }
        "05" { Show-Scene05 }
        "06" { Show-Scene06 }
        "07" { Show-Scene07 }
        "08" { Show-Scene08 }
        "09" { Show-Scene09 }
        "10" { Show-Scene10 }
        "11" { Show-Scene11 }
        "12" { Show-Scene12 }
        "13" { Show-Scene13 }
        "14" { Show-Scene14 }
        "15" { Show-Scene15 }
        "16" { Show-Scene16 }
    }
}

if ($Scene) {
    Invoke-Scene $Scene
    exit 0
}

while ($true) {
    Clear-Host
    Write-Host "入网体检视频截屏场景" -ForegroundColor Cyan
    Write-Host "按 Win+Shift+S 截图；保存到 materials\视频素材" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "01  固件身份与 SHA-256"
    Write-Host "02  固件解包结果"
    Write-Host "03  FirmAE/QEMU 影子设备运行状态"
    Write-Host "04  九项负向探针结果"
    Write-Host "05  DIR-825E 默认口令 E1 证据"
    Write-Host "06  DCS-960L 证据与最终判定"
    Write-Host "07  MaaS 真实调用与引用守卫"
    Write-Host "08  准入契约与 manifest 校验"
    Write-Host "09  校园与企业场景差异"
    Write-Host "10  同族影响面评测"
    Write-Host "11  端到端运行产物"
    Write-Host "12  复杂场景矩阵与 P0 运行回执"
    Write-Host "13  DNS / NTP / WAN 故障窗口"
    Write-Host "14  三设备三轮重置与策略共识"
    Write-Host "15  身份与投毒回归"
    Write-Host "16  华为云部署架构"
    Write-Host ""
    $choice = Read-Host "输入场景编号；输入 Q 退出"
    if ($choice -eq "Q") {
        break
    }
    if ($choice -notin @("01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14", "15", "16")) {
        continue
    }
    Clear-Host
    Invoke-Scene $choice
    Write-Host ""
    Read-Host "按回车返回菜单"
}
