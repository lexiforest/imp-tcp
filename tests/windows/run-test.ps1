# Put the verified DLL beside the actual test binary, including custom target dirs.
param([Parameter(Mandatory)][string]$TestName, [string[]]$CargoArgs)
$ErrorActionPreference = 'Stop'
$artifacts = cargo test --locked -p imp-tcp @CargoArgs --no-run --message-format=json-render-diagnostics
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$exe = @($artifacts | ConvertFrom-Json | Where-Object { $_.executable -and $_.profile.test } | ForEach-Object executable)
if ($exe.Count -ne 1) { throw "Expected one test executable" }
Copy-Item "$env:RUNNER_TEMP/wintun/bin/amd64/wintun.dll" (Split-Path $exe[0]) -Force
& $exe[0] --ignored --exact $TestName --nocapture | Tee-Object -Variable output
if ($LASTEXITCODE) { exit $LASTEXITCODE }
if (-not ($output -match 'test result: ok\. 1 passed')) { throw "Missing test $TestName" }
