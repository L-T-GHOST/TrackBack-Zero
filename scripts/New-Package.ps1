# Builds a folder and zip to copy to a test machine, with a SHA-256 list. It is NOT signed.
param([string]$Output = (Join-Path (Split-Path $PSScriptRoot -Parent) 'package'))
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
if (Test-Path -LiteralPath $Output) { throw "$Output already exists. Remove it or choose another folder." }

function Invoke-Dotnet { & dotnet @args; if ($LASTEXITCODE -ne 0) { throw "dotnet $args failed." } }
Invoke-Dotnet test "$repo\TrackBackZero.slnx" -c Release
foreach ($project in 'Service', 'Setup') { Invoke-Dotnet publish "$repo\src\TrackBackZero.$project" -c Release -o "$Output\publish" }
Invoke-Dotnet publish "$repo\src\TrackBackZero.App" -c Release -o "$Output\app"
Copy-Item -LiteralPath "$repo\scripts", "$repo\docs" -Destination $Output -Recurse

# One list inside 'publish', which is what setup and upgrade check.
$folder = (Resolve-Path -LiteralPath "$Output\publish").ProviderPath
Get-ChildItem -LiteralPath $folder -Recurse -File | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName).Hash, $_.FullName.Substring($folder.Length + 1)
} | Set-Content -LiteralPath "$folder\SHA256SUMS.txt" -Encoding UTF8
Compress-Archive -Path "$Output\*" -DestinationPath "$Output.zip" -Force
Write-Host "Package: $Output.zip"
Write-Host "Its SHA-256: $((Get-FileHash -LiteralPath "$Output.zip").Hash)"
