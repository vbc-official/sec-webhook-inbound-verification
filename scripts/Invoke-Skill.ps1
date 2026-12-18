<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-webhook-inbound-verification.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-webhook-inbound-verification'
)

$ErrorActionPreference = 'Stop'
$SkillId = '173'
$SkillSlug = 'sec-webhook-inbound-verification'
$RepoUrl = 'https://github.com/vbc-official/sec-webhook-inbound-verification.git'

$RequiredInputs = @(
    @{ Field = 'Webhook Provider Spec'; Detail = 'Signature header format (e.g., `Stripe-Signature`, `X-Hub-Signature-256`, `X-Slack-Signature`).' },
    @{ Field = 'Web Framework & Middleware'; Detail = 'Express, Fastify, Next.js, Django, or FastAPI raw-body handling setup.' },
    @{ Field = 'Replay & Idempotency Store'; Detail = 'Redis or DB table for tracking processed event IDs.' },
    @{ Field = 'Secret Rotation Support'; Detail = 'Whether multiple active signing secrets must be supported during rotation.' }
)
$Checklist = @(
    'Raw-body webhook verification middleware with constant-time comparison.',
    'Timestamp tolerance check (<= 5 min) and multi-secret rotation support.',
    'Idempotency-key deduplication guard for processed webhook events.',
    'Unit/integration tests covering tampered payload, expired timestamp, and replay.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Verifying Inbound Webhook Signatures and Replay Windows'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
