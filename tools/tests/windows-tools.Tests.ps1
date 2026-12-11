# Windows PowerShell 5.1 checks of tools/*.ps1. Touches no firmware variable, disk or network.
$ErrorActionPreference = 'Stop'
Import-Module PSScriptAnalyzer -RequiredVersion 1.24.0
$script:failed = 0
$sourceParameters = 'TypeDefinition', 'MemberDefinition', 'Namespace', 'Name', 'Language', 'UsingNamespace'

function Assert([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }

function Test([string]$Name, [scriptblock]$Body) {
    try { & $Body; Write-Host "PASS $Name" }
    catch { $script:failed++; Write-Host "FAIL ${Name}: $_" }
}

foreach ($file in Get-ChildItem -LiteralPath (Split-Path -Parent $PSScriptRoot) -Filter '*.ps1' -File) {
    Test $file.Name {
        $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$errors)
        Assert ($errors.Count -eq 0) ($errors | Out-String)
        $findings = @(Invoke-ScriptAnalyzer -Path $file.FullName -Severity Error)
        Assert ($findings.Count -eq 0) ($findings | Out-String)
        # Compile each Add-Type made only of source parameters and string constants; C# is compiled, never run.
        foreach ($call in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] -and
                $n.GetCommandName() -eq 'Add-Type' }, $true)) {
            $literal = $call.Redirections.Count -eq 0 -and @($call.CommandElements | Select-Object -Skip 1 | Where-Object {
                -not ($_ -is [Management.Automation.Language.StringConstantExpressionAst] -or
                    ($_ -is [Management.Automation.Language.CommandParameterAst] -and $null -eq $_.Argument -and
                     $_.ParameterName -in $sourceParameters)) }).Count -eq 0
            $at = "$($file.Name):$($call.Extent.StartLineNumber)"
            if ($literal) { & ([scriptblock]::Create($call.Extent.Text)) | Out-Null; Write-Host "  compiled $at" }
            else { Write-Host "  skipped $at (non-literal arguments)" }
        }
    }
}

Test 'Bundle versions' {
    $deploy = Join-Path (Split-Path -Parent $PSScriptRoot) 'deploy-usb-root.ps1'
    $ast = [Management.Automation.Language.Parser]::ParseFile($deploy, [ref]$null, [ref]$null)
    foreach ($definition in $ast.FindAll({ param($n)
            $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $n.Name -in @('Test-BundleVersion', 'Get-BundleVersion') }, $true)) {
        . ([scriptblock]::Create($definition.Extent.Text))
    }
    $cases = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'bundle-version-cases.json') | ConvertFrom-Json
    foreach ($value in $cases.valid) { Assert (Test-BundleVersion $value) "Rejected $value" }
    foreach ($value in $cases.invalid) { Assert (-not (Test-BundleVersion $value)) "Accepted $value" }
    $manifest = [pscustomobject]@{
        manifest_version = 1
        version = '0.1.0+gaaaaaaa'
        base_version = '0.1.0'
        device_commit = ('a' * 40)
        core_commit = ('b' * 40)
        device_dirty = $false
        core_dirty = $false
        dirty = $false
        usb_root_extent_required = $true
    }
    Assert ((Get-BundleVersion $manifest) -ceq $manifest.version) 'clean manifest'
    foreach ($change in @(@{ manifest_version = 2 }, @{ manifest_version = '1' },
            @{ version = '0.1.0+gccccccc' }, @{ base_version = '0.01.0' },
            @{ device_commit = ('A' * 40) }, @{ core_commit = 'abc' },
            @{ core_dirty = 'false' }, @{ dirty = $true },
            @{ usb_root_extent_required = $false })) {
        $bad = $manifest | ConvertTo-Json | ConvertFrom-Json
        foreach ($key in $change.Keys) { $bad.$key = $change[$key] }
        $rejected = $false
        try { $null = Get-BundleVersion $bad } catch { $rejected = $true }
        Assert $rejected ('Accepted invalid manifest: ' + ($change | ConvertTo-Json -Compress))
    }
    foreach ($deviceDirty in @($false, $true)) {
        foreach ($coreDirty in @($false, $true)) {
            $manifest.device_dirty = $deviceDirty
            $manifest.core_dirty = $coreDirty
            $manifest.dirty = $deviceDirty -or $coreDirty
            $manifest.version = '0.1.0+gaaaaaaa'
            if ($manifest.dirty) { $manifest.version += '-dirty' }
            Assert ((Get-BundleVersion $manifest) -ceq $manifest.version) 'dirty manifest'
        }
    }
}

Test 'FirmwareBoot load option' {
    $boot = [UniXnuYoga.FirmwareBoot]
    $guid = [Guid]'00112233-4455-6677-8899-aabbccddeeff'
    $path = '\EFI\BOOT\BOOTAA64.EFI'
    $option = $boot::LoadOption('UEFI test', 2, 2048, 409600, $guid, $path)
    $name = [Text.Encoding]::Unicode.GetBytes("UEFI test`0")
    $file = [Text.Encoding]::Unicode.GetBytes("$path`0")
    $hd = 6 + $name.Length
    $fp = $hd + 42
    $end = $fp + 4 + $file.Length
    Assert ([BitConverter]::ToUInt32($option, 0) -eq 1) 'attributes'
    Assert ([BitConverter]::ToUInt16($option, 4) -eq 96) 'FilePathListLength'
    Assert ($option.Length -eq $end + 4) 'option length'
    Assert ($boot::Same([byte[]]$option[6..($hd - 1)], $name)) 'description'
    Assert ($option[$hd] -eq 4 -and $option[$hd + 1] -eq 1 -and [BitConverter]::ToUInt16($option, $hd + 2) -eq 42) 'HD node'
    Assert ([BitConverter]::ToUInt32($option, $hd + 4) -eq 2 -and [BitConverter]::ToUInt64($option, $hd + 8) -eq 2048 -and
        [BitConverter]::ToUInt64($option, $hd + 16) -eq 409600) 'HD geometry'
    Assert ($boot::Same([byte[]]$option[($hd + 24)..($hd + 39)], $guid.ToByteArray())) 'HD GUID'
    Assert ($option[$hd + 40] -eq 2 -and $option[$hd + 41] -eq 2) 'HD GPT types'
    Assert ($option[$fp] -eq 4 -and $option[$fp + 1] -eq 4 -and [BitConverter]::ToUInt16($option, $fp + 2) -eq 4 + $file.Length) 'file node'
    Assert ($boot::Same([byte[]]$option[($fp + 4)..($end - 1)], $file)) 'file path'
    Assert ($boot::Same([byte[]]$option[$end..($end + 3)], [byte[]](0x7f, 0xff, 4, 0))) 'end node'

    $decoded = ''
    Assert ($boot::Target($option, [ref]$decoded) -eq $guid -and $decoded -ceq $path) 'Target round trip'
    $inactive = [byte[]]$option.Clone(); $inactive[0] = 0
    Assert ($boot::Target($inactive, [ref]$decoded) -eq [Guid]::Empty) 'inactive option'
    Assert ($boot::Target([byte[]]$option[0..($option.Length - 2)], [ref]$decoded) -eq [Guid]::Empty) 'truncated path list'
    $noHd = [byte[]]($option[0..($hd - 1)] + $option[$fp..($option.Length - 1)])
    [BitConverter]::GetBytes([uint16]($end + 4 - $fp)).CopyTo($noHd, 4)
    $decoded = ''
    Assert ($boot::Target($noHd, [ref]$decoded) -eq [Guid]::Empty -and $decoded -ceq $path) 'no HD node'
}

Test 'FirmwareBoot Same' {
    $boot = [UniXnuYoga.FirmwareBoot]
    Assert ($boot::Same($null, $null)) 'both null'
    Assert (-not $boot::Same($null, [byte[]]1)) 'one null'
    Assert ($boot::Same([byte[]](1, 2), [byte[]](1, 2))) 'equal'
    Assert (-not $boot::Same([byte[]](1, 2), [byte[]](1, 3))) 'different byte'
    Assert (-not $boot::Same([byte[]]1, [byte[]](1, 2))) 'different length'
}

if ($script:failed) { Write-Host "$script:failed failed"; exit 1 }
