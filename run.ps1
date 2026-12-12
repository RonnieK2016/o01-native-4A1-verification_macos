param([string]$ReadElf = 'llvm-readelf', [string]$Out = ('evidence-' + (Get-Date -Format 'yyyyMMdd-HHmmss')))
$ErrorActionPreference = 'Stop'
python "$PSScriptRoot/verify.py" --out $Out --readelf $ReadElf
exit $LASTEXITCODE
