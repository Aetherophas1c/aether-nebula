<#
.SYNOPSIS
    Configures the Windows Defender Firewall physical kill-switch for fingerprint-chromium.

.DESCRIPTION
    Enforces the exact single Outbound Block rule specified in
    docs/plans/06-security-and-acceptance.md so that the self-compiled chrome.exe can ONLY
    communicate with loopback (127.0.0.1 / ::1) and is physically blocked from any direct
    IPv4/IPv6 outbound connection if Xray stops or misconfigures.

    Because Windows Firewall Outbound Block rules ALWAYS override Allow rules, a single
    Block rule covering all non-loopback IPv4/IPv6 ranges is required.

.PARAMETER Action
    Apply  : Idempotently remove any stale rule and apply the exact single Block rule.
    Status : Inspect and verify the firewall rule, program path, and non-loopback ranges.
    Remove : Idempotently remove the firewall rule.

.PARAMETER ChromePath
    Path to fingerprint-chromium chrome.exe.
    Defaults to <RepoRoot>\PrivateBrowserManager\bin\chromium\chrome.exe.

.PARAMETER RuleName
    Windows Firewall rule DisplayName. Defaults to "Block-FP-Chromium-NonLoopback-Out".

.EXAMPLE
    .\scripts\setup_firewall.ps1 -Action Apply
    .\scripts\setup_firewall.ps1 -Action Status
    .\scripts\setup_firewall.ps1 -Action Remove
    .\scripts\setup_firewall.ps1 -Action Apply -ChromePath "D:\PrivateBrowserManager\bin\chromium\chrome.exe"
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("Apply", "Status", "Remove")]
    [string]$Action = "Apply",

    [Parameter(Mandatory = $false)]
    [string]$ChromePath = "",

    [Parameter(Mandatory = $false)]
    [string]$RuleName = "Block-FP-Chromium-NonLoopback-Out"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Exact non-loopback IPv4 + IPv6 remote address ranges (excludes ONLY 127.0.0.1 and ::1)
$NonLoopbackRanges = @(
    "0.0.0.0-127.0.0.0",
    "127.0.0.2-255.255.255.255",
    "::/128",
    "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
)

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Administrator {
    if (-not (Test-IsAdministrator)) {
        throw "This operation requires an elevated Administrator PowerShell session. Right-click PowerShell and select 'Run as Administrator'."
    }
}

function Resolve-TargetChromePath {
    param([string]$InputPath)

    if ([string]::IsNullOrWhiteSpace($InputPath)) {
        $repoRoot = Split-Path -Path $PSScriptRoot -Parent
        $candidate = Join-Path -Path $repoRoot -ChildPath "PrivateBrowserManager\bin\chromium\chrome.exe"
    }
    else {
        $candidate = $InputPath
    }

    return [System.IO.Path]::GetFullPath($candidate)
}

function Get-ExistingRules {
    param([string]$DisplayName)
    return @(Get-NetFirewallRule -DisplayName $DisplayName -ErrorAction SilentlyContinue)
}

function Normalize-FirewallRange {
    param([string]$Range)
    $trimmed = $Range.Trim().ToLowerInvariant()
    if ($trimmed -eq "::/128") {
        return "::"
    }
    return $trimmed
}

function Show-RuleStatus {
    param(
        [string]$DisplayName,
        [string]$ExpectedProgram
    )

    $rules = @(Get-ExistingRules -DisplayName $DisplayName)
    if ($rules.Count -eq 0) {
        Write-Host "[MISSING] Firewall rule '$DisplayName' is NOT installed." -ForegroundColor Yellow
        return $false
    }

    if ($rules.Count -gt 1) {
        Write-Host "[WARN] Found $($rules.Count) duplicate rules named '$DisplayName'. Re-run with -Action Apply to deduplicate." -ForegroundColor Yellow
    }

    $expectedNormalized = @($NonLoopbackRanges | ForEach-Object { Normalize-FirewallRange $_ })

    $allValid = $true
    foreach ($rule in $rules) {
        $appFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule
        $addrFilter = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule

        $actualRanges = @($addrFilter.RemoteAddress)
        $actualNormalized = @($actualRanges | ForEach-Object { Normalize-FirewallRange $_ })
        $missingRanges = @($expectedNormalized | Where-Object { $actualNormalized -notcontains $_ })
        $extraRanges = @($actualNormalized | Where-Object { $expectedNormalized -notcontains $_ })

        $programMatches = [string]::Equals(
            $appFilter.Program,
            $ExpectedProgram,
            [System.StringComparison]::OrdinalIgnoreCase
        )
        $ruleValid = (
            ($rule.Direction.ToString() -eq "Outbound") -and
            ($rule.Action.ToString() -eq "Block") -and
            ($rule.Enabled.ToString() -eq "True") -and
            ($rule.Profile.ToString() -eq "Any") -and
            $programMatches -and
            ($missingRanges.Count -eq 0) -and
            ($extraRanges.Count -eq 0)
        )

        Write-Host "Rule DisplayName : $($rule.DisplayName)" -ForegroundColor Cyan
        Write-Host "  Enabled        : $($rule.Enabled)"
        Write-Host "  Direction      : $($rule.Direction)"
        Write-Host "  Action         : $($rule.Action)"
        Write-Host "  Profile        : $($rule.Profile)"
        Write-Host "  Program        : $($appFilter.Program)"
        Write-Host "  Expected Prog  : $ExpectedProgram"
        Write-Host "  RemoteAddress  : $($actualRanges -join ', ')"

        if (-not $ruleValid) {
            $allValid = $false
            if (-not $programMatches) {
                Write-Host "  [MISMATCH] Program path does not match expected chrome.exe path." -ForegroundColor Red
            }
            if ($missingRanges.Count -gt 0) {
                Write-Host "  [MISMATCH] Missing non-loopback ranges: $($missingRanges -join ', ')" -ForegroundColor Red
            }
            if ($extraRanges.Count -gt 0) {
                Write-Host "  [MISMATCH] Unexpected ranges: $($extraRanges -join ', ')" -ForegroundColor Red
            }
        }
    }

    if ($allValid -and $rules.Count -eq 1) {
        Write-Host "[OK] Firewall physical kill-switch is active and matches specification." -ForegroundColor Green
        return $true
    }

    return $false
}

$ResolvedChromePath = Resolve-TargetChromePath -InputPath $ChromePath

switch ($Action) {
    "Apply" {
        Assert-Administrator

        if (-not (Test-Path -LiteralPath $ResolvedChromePath -PathType Leaf)) {
            Write-Warning "chrome.exe was not found yet at '$ResolvedChromePath'. The rule will still be bound to this exact path; verify the path once Chromium is extracted."
        }

        $existing = @(Get-ExistingRules -DisplayName $RuleName)
        if ($existing.Count -gt 0) {
            if ($PSCmdlet.ShouldProcess($RuleName, "Remove $($existing.Count) existing firewall rule(s) before idempotent re-apply")) {
                $existing | Remove-NetFirewallRule
            }
        }

        if ($PSCmdlet.ShouldProcess($ResolvedChromePath, "Create Outbound Block non-loopback firewall rule '$RuleName'")) {
            New-NetFirewallRule `
                -DisplayName $RuleName `
                -Description "Physically block fingerprint-chromium from all non-loopback outbound IPv4/IPv6 traffic (allows 127.0.0.1 and ::1 only)." `
                -Direction Outbound `
                -Program $ResolvedChromePath `
                -Action Block `
                -RemoteAddress $NonLoopbackRanges `
                -Profile Any `
                -Enabled True | Out-Null

            Write-Host "[APPLIED] Firewall rule '$RuleName' created for '$ResolvedChromePath'." -ForegroundColor Green
            $verified = Show-RuleStatus -DisplayName $RuleName -ExpectedProgram $ResolvedChromePath
            if (-not $verified) {
                throw "Post-apply verification failed for firewall rule '$RuleName'."
            }
        }
    }

    "Status" {
        if (-not (Test-IsAdministrator)) {
            Write-Warning "Running without Administrator privileges; reading firewall rules may be restricted on hardened systems."
        }
        $ok = Show-RuleStatus -DisplayName $RuleName -ExpectedProgram $ResolvedChromePath
        if (-not $ok) {
            exit 1
        }
    }

    "Remove" {
        Assert-Administrator
        $existing = @(Get-ExistingRules -DisplayName $RuleName)
        if ($existing.Count -eq 0) {
            Write-Host "[OK] Firewall rule '$RuleName' is not present (nothing to remove)." -ForegroundColor Green
            return
        }

        if ($PSCmdlet.ShouldProcess($RuleName, "Remove $($existing.Count) firewall rule(s)")) {
            $existing | Remove-NetFirewallRule
            Write-Host "[REMOVED] Removed $($existing.Count) firewall rule(s) named '$RuleName'." -ForegroundColor Green
        }
    }
}
