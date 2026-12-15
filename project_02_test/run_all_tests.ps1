# Bản Windows (PowerShell) của run_all_tests.sh: build, test, clippy và lưu log.
# Kịch bản E2E qua CLI (e2e_cli.sh) cần bash/curl/sqlite3; trên Windows chạy bằng Git Bash:
#   bash project_02_test/e2e_cli.sh <thư_mục_source>
$ErrorActionPreference = "Continue"
$Here = $PSScriptRoot
if (Test-Path "$Here/../Cargo.toml") { $Src = Resolve-Path "$Here/.." }
elseif (Test-Path "$Here/../project_02_source/Cargo.toml") { $Src = Resolve-Path "$Here/../project_02_source" }
else { Write-Error "Không tìm thấy thư mục source (Cargo.toml)"; exit 1 }

$Logs = Join-Path $Here "logs"
New-Item -ItemType Directory -Force -Path $Logs | Out-Null
Set-Location $Src

$failed = $false
$steps = @(
    @{ Name = "cargo build";  Log = "build.log";  Args = @("build", "--workspace", "--all-targets") },
    @{ Name = "cargo test";   Log = "test.log";   Args = @("test", "--workspace") },
    @{ Name = "cargo clippy"; Log = "clippy.log"; Args = @("clippy", "--workspace", "--all-targets", "--", "-D", "warnings") }
)
foreach ($s in $steps) {
    Write-Host "`n=== $($s.Name) ==="
    & cargo @($s.Args) 2>&1 | Tee-Object -FilePath (Join-Path $Logs $s.Log)
    $ok = ($LASTEXITCODE -eq 0)
    if (-not $ok) { $failed = $true }
    Write-Host ("{0,-14} {1}" -f $s.Name, $(if ($ok) { "PASS" } else { "FAIL" }))
}
Select-String -Path (Join-Path $Logs "test.log") -Pattern "^test result" | ForEach-Object { $_.Line }
if ($failed) { exit 1 } else { exit 0 }
