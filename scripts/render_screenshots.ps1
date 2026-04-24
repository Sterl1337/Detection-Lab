param(
    [string]$ProjectRoot = "",
    [switch]$ReRunAnalyzer
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not $ProjectRoot) {
    $ProjectRoot = Split-Path -Parent $PSScriptRoot
}

$samplePath = Join-Path $ProjectRoot "sample_logs\windows_events.jsonl"
$reportPath = Join-Path $ProjectRoot "reports\incident_report.md"
$csvPath = Join-Path $ProjectRoot "reports\findings.csv"
$screenshotsPath = Join-Path $ProjectRoot "screenshots"
$runOutputPath = Join-Path $ProjectRoot "reports\analyzer_run_output.txt"
$python = "C:\Users\zxcob\AppData\Local\Programs\Python\Python313\python.exe"

New-Item -ItemType Directory -Force -Path $screenshotsPath | Out-Null

function Redact-Text {
    param([string]$Text)

    $value = $Text
    $value = [regex]::Replace($value, '\b\d{1,3}(?:\.\d{1,3}){3}\b', '[redacted-ip]')
    $value = [regex]::Replace($value, '\bWS-\d+\b', '[host]')
    $value = [regex]::Replace($value, '\bCORP\\[A-Za-z0-9._-]+\b', 'CORP\[user]')
    $value = $value.Replace($ProjectRoot, '.')
    return $value
}

if ($ReRunAnalyzer) {
    Push-Location $ProjectRoot
    try {
        $output = & $python .\scripts\analyze_logs.py 2>&1
        ($output | ForEach-Object { Redact-Text ([string]$_) }) | Set-Content -Path $runOutputPath -Encoding UTF8
    }
    finally {
        Pop-Location
    }
}

Add-Type -AssemblyName System.Drawing

$bg = [System.Drawing.Color]::FromArgb(11, 18, 32)
$panel = [System.Drawing.Color]::FromArgb(17, 24, 39)
$accent = [System.Drawing.Color]::FromArgb(34, 197, 94)
$text = [System.Drawing.Color]::FromArgb(229, 231, 235)
$muted = [System.Drawing.Color]::FromArgb(148, 163, 184)
$grid = [System.Drawing.Color]::FromArgb(31, 41, 55)

function Save-PanelImage {
    param(
        [string]$Title,
        [string[]]$Lines,
        [string]$Path
    )

    $width = 1500
    $height = 920
    $bmp = New-Object System.Drawing.Bitmap $width, $height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
    $g.Clear($bg)

    $panelBrush = New-Object System.Drawing.SolidBrush $panel
    $titleBrush = New-Object System.Drawing.SolidBrush $accent
    $textBrush = New-Object System.Drawing.SolidBrush $text
    $mutedBrush = New-Object System.Drawing.SolidBrush $muted
    $borderPen = New-Object System.Drawing.Pen $grid, 2

    $titleFont = New-Object System.Drawing.Font "Consolas", 26, ([System.Drawing.FontStyle]::Bold)
    $bodyFont = New-Object System.Drawing.Font "Consolas", 16

    $g.FillRectangle($panelBrush, 32, 32, $width - 64, $height - 64)
    $g.DrawRectangle($borderPen, 32, 32, $width - 64, $height - 64)
    $g.DrawString($Title, $titleFont, $titleBrush, 72, 62)

    $layoutRect = New-Object System.Drawing.RectangleF(72, 120, ([single]($width - 144)), ([single]($height - 180)))
    $y = $layoutRect.Y

    foreach ($rawLine in $Lines) {
        $line = Redact-Text $rawLine
        $brush = if ($line.StartsWith("#") -or $line.StartsWith("##") -or $line.StartsWith("Processed ") -or $line.StartsWith("Generated ") -or $line.StartsWith("CSV output") -or $line.StartsWith("Report output")) { $mutedBrush } else { $textBrush }

        $lineHeight = 28
        $measure = $g.MeasureString($line, $bodyFont, [int]$layoutRect.Width)
        $rect = New-Object System.Drawing.RectangleF($layoutRect.X, $y, $layoutRect.Width, [Math]::Max($lineHeight, $measure.Height))
        $g.DrawString($line, $bodyFont, $brush, $rect)
        $y += $rect.Height + 6
        if ($y -gt ($height - 90)) {
            break
        }
    }

    $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)

    $titleFont.Dispose()
    $bodyFont.Dispose()
    $panelBrush.Dispose()
    $titleBrush.Dispose()
    $textBrush.Dispose()
    $mutedBrush.Dispose()
    $borderPen.Dispose()
    $g.Dispose()
    $bmp.Dispose()
}

$runLines = if (Test-Path $runOutputPath) { Get-Content $runOutputPath } else { @("python .\scripts\analyze_logs.py", "Run with -ReRunAnalyzer to capture current output.") }
$reportLines = Get-Content $reportPath | Select-Object -First 36
$csvLines = Get-Content $csvPath | Select-Object -First 14
$diagramLines = Get-Content (Join-Path $ProjectRoot "diagrams\detection_flow.mmd")

Save-PanelImage -Title "Analyzer Run" -Lines $runLines -Path (Join-Path $screenshotsPath "01-analyzer-run.png")
Save-PanelImage -Title "Incident Report Preview" -Lines $reportLines -Path (Join-Path $screenshotsPath "02-incident-report.png")
Save-PanelImage -Title "Detection Workflow" -Lines $diagramLines -Path (Join-Path $screenshotsPath "03-detection-flow.png")
Save-PanelImage -Title "Findings CSV Preview" -Lines $csvLines -Path (Join-Path $screenshotsPath "04-findings-csv.png")

Write-Output "Screenshots refreshed in $screenshotsPath"
