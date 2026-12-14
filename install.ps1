param(
    [ValidateSet("all", "antigravity", "claude")]
    [string]$Target = "all"
)

$ErrorActionPreference = "Stop"
$RepoDir = $PSScriptRoot

$Destinations = @()
if ($Target -in @("all", "antigravity")) {
    $Destinations += (Join-Path $env:USERPROFILE ".gemini\config\skills\cisco-shem-v2")
    $Destinations += (Join-Path $env:USERPROFILE ".agents\skills\cisco-shem-v2")
}
if ($Target -in @("all", "claude")) {
    $Destinations += (Join-Path $env:USERPROFILE ".claude\skills\cisco-shem-v2")
}

$ItemsToCopy = @("SKILL.md", "cli.py", "references", "engine", "assets", "blueprints")

foreach ($Dst in $Destinations) {
    $Parent = Split-Path $Dst -Parent
    if (-not (Test-Path $Parent)) {
        New-Item -ItemType Directory -Path $Parent -Force | Out-Null
    }
    if (Test-Path $Dst) {
        Remove-Item -Path $Dst -Recurse -Force
    }
    New-Item -ItemType Directory -Path $Dst -Force | Out-Null

    foreach ($Item in $ItemsToCopy) {
        $SrcPath = Join-Path $RepoDir $Item
        if (Test-Path $SrcPath) {
            Copy-Item -Path $SrcPath -Destination (Join-Path $Dst $Item) -Recurse -Force
        }
    }

    foreach ($RelPath in @("SKILL.md", "references\REPORT_STYLE.md")) {
        $FilePath = Join-Path $Dst $RelPath
        if (Test-Path $FilePath) {
            $Content = Get-Content -Path $FilePath -Raw -Encoding UTF8
            $Content = $Content.Replace("{{SKILL_DIR}}", $Dst)
            Set-Content -Path $FilePath -Value $Content -Encoding UTF8
        }
    }

    Write-Host "[OK] Установлено: $Dst" -ForegroundColor Green
}

Write-Host ""
Write-Host "Готово! Скилл cisco-shem-v2 готов к работе в Antigravity и Claude Code." -ForegroundColor Cyan
Write-Host "Не забудьте установить зависимости: pip install -r requirements.txt" -ForegroundColor Gray
