# SAST (Bandit) and the security test suite. Any Bandit finding stops the script.
$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $true
$py = if ($env:PYTHON) { $env:PYTHON } else { "python" }
New-Item -ItemType Directory -Force -Path reports | Out-Null

Write-Host "== Bandit (SAST) over app/ and scripts/ =="
& $py -m bandit -r app scripts -f json -o reports/bandit.json
if ($LASTEXITCODE -ne 0) { Write-Host "Bandit JSON run reported findings; see reports/bandit.json" }
& $py -m bandit -r app scripts -f txt -o reports/bandit.txt
Write-Host "Bandit: no issues"

Write-Host "== Security test suite =="
& $py -m pytest -v tests --junitxml=reports/pytest-junit.xml 2>&1 | Tee-Object -FilePath reports/pytest.log
if ($LASTEXITCODE -ne 0) { exit 1 }
Write-Host "Evidence written to reports/"
