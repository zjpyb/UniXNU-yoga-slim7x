[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][Guid]$EspId,
    [switch]$Update,
    [switch]$ReplaceEcid
)

$ErrorActionPreference = 'Stop'

$espRoot = '\\?\Volume{' + $EspId.ToString() + '}\'
$esp = @(Get-Partition | Where-Object { $_.AccessPaths -contains $espRoot })
$espVolume = @(Get-Volume | Where-Object Path -eq $espRoot)
if ($esp.Count -ne 1 -or $espVolume.Count -ne 1) { throw 'Expected one FAT32 EFI partition on an external USB disk.' }
$disk = Get-Disk -Number $esp[0].DiskNumber
if ($disk.BusType -ne 'USB' -or $disk.IsBoot -or $disk.IsSystem -or $esp[0].IsBoot -or $esp[0].IsSystem -or
    $esp[0].GptType -ne '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -or $espVolume[0].FileSystem -ne 'FAT32') {
    throw 'Expected one FAT32 EFI partition on an external USB disk.'
}
$directory = $espRoot + 'EFI\UniXNU'
$path = $directory + '\Identity.bin'
$staging = $directory + '\Identity.bin.new'

function Get-Crc32([byte[]]$Data, [int]$Count) {
    $crc = [uint32]::MaxValue
    for ($i = 0; $i -lt $Count; $i++) {
        $crc = [uint32]($crc -bxor $Data[$i])
        for ($bit = 0; $bit -lt 8; $bit++) {
            $crc = if ($crc -band 1) { [uint32](($crc -shr 1) -bxor 3988292384) } else { [uint32]($crc -shr 1) }
        }
    }
    [uint32]($crc -bxor [uint32]::MaxValue)
}

function Test-Token([byte[]]$Bytes) {
    foreach ($b in $Bytes) { if (-not (($b -ge 48 -and $b -le 57) -or ($b -ge 65 -and $b -le 90))) { return $false } }
    $true
}

function Test-Mac([byte[]]$Mac) { ($Mac.Count -eq 6) -and -not ($Mac[0] -band 1) -and ($Mac | Where-Object { $_ }) }

function Read-Identity([byte[]]$Data) {
    if ($Data.Count -ne 64 -or [Text.Encoding]::ASCII.GetString($Data, 0, 4) -cne 'DRID' -or
        [BitConverter]::ToUInt16($Data, 4) -ne 2 -or [BitConverter]::ToUInt16($Data, 6) -ne 0 -or
        ($Data[22..27] + $Data[55..59] | Where-Object { $_ }) -or
        [BitConverter]::ToUInt32($Data, 60) -ne (Get-Crc32 $Data 60) -or [BitConverter]::ToUInt64($Data, 8) -eq 0 -or
        -not (Test-Mac $Data[16..21]) -or -not (Test-Token $Data[28..37]) -or -not (Test-Token $Data[38..54])) {
        throw 'The existing identity file is not a valid version 2 record; it was left unchanged.'
    }
    @{ Ecid = [byte[]]$Data[8..15]; Mac = [byte[]]$Data[16..21]; Serial = [byte[]]$Data[28..37]; Mlb = [byte[]]$Data[38..54] }
}

function Read-Secret([string]$Prompt) {
    $secure = Read-Host -Prompt $Prompt -AsSecureString
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer).Trim() }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer); $secure.Dispose() }
}

function Read-Token([string]$Label, [int]$Length, [byte[]]$Current) {
    $suffix = if ($Current) { ' (empty keeps the current value)' } else { '' }
    $text = Read-Secret "$Label, $Length characters$suffix"
    if (-not $text -and $Current) { return $Current }
    $bytes = [Text.Encoding]::ASCII.GetBytes($text.ToUpperInvariant())
    if ($bytes.Count -ne $Length -or -not (Test-Token $bytes)) { throw "The $Label must be $Length characters 0-9 or A-Z." }
    $bytes
}

function ConvertTo-Mac([string]$Text) {
    $hex = $Text -replace '[:-]', ''
    if ($hex -notmatch '^[0-9A-Fa-f]{12}$') { return $null }
    $mac = [byte[]](0..5 | ForEach-Object { [Convert]::ToByte($hex.Substring($_ * 2, 2), 16) })
    if (Test-Mac $mac) { $mac } else { $null }
}

function Read-Mac([byte[]]$Current) {
    $default = $Current
    $suffix = ' (empty keeps the current value)'
    if (-not $Current) {
        $adapters = @(Get-NetAdapter -Physical | Where-Object { $_.NdisPhysicalMedium -eq 9 -and $_.InterfaceDescription -match 'Qualcomm' })
        if ($adapters.Count -eq 1) { $default = ConvertTo-Mac $adapters[0].PermanentAddress }
        $suffix = if ($default) { ' (empty uses the built-in Wi-Fi permanent address)' } else { '' }
    }
    $text = Read-Secret "Wi-Fi MAC address$suffix"
    if (-not $text -and $default) { return $default }
    $mac = ConvertTo-Mac $text
    if (-not $mac) { throw 'The Wi-Fi MAC address must be six unicast, nonzero bytes.' }
    $mac
}

function Read-Ecid {
    $text = Read-Secret 'Existing ECID as hexadecimal (empty generates a new one)'
    if ($text) {
        $hex = $text -replace '^0[xX]', ''
        if ($hex -notmatch '^[0-9A-Fa-f]{1,16}$' -or [Convert]::ToUInt64($hex, 16) -eq 0) {
            throw 'The ECID must be a nonzero 64-bit hexadecimal value.'
        }
        return [BitConverter]::GetBytes([Convert]::ToUInt64($hex, 16))
    }
    $ecid = New-Object byte[] 8
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { do { $random.GetBytes($ecid) } while (-not ($ecid | Where-Object { $_ })) } finally { $random.Dispose() }
    $ecid
}

$current = @{}
if ([IO.File]::Exists($path)) {
    $current = Read-Identity ([IO.File]::ReadAllBytes($path))
    if (-not $Update -and -not $ReplaceEcid) {
        Write-Output 'Identity file is valid and unchanged.'
        return
    }
} elseif ($Update -or $ReplaceEcid) {
    throw 'No identity file exists yet; run without -Update or -ReplaceEcid to create one.'
}

[byte[]]$ecid = if ($current.Count -and -not $ReplaceEcid) { $current.Ecid } else { Read-Ecid }
$keep = $current.Count -and -not $Update
[byte[]]$serial = if ($keep) { $current.Serial } else { Read-Token 'Serial number' 10 $current['Serial'] }
[byte[]]$mlb = if ($keep) { $current.Mlb } else { Read-Token 'MLB' 17 $current['Mlb'] }
[byte[]]$mac = if ($keep) { $current.Mac } else { Read-Mac $current['Mac'] }

$record = New-Object byte[] 64
[Text.Encoding]::ASCII.GetBytes('DRID').CopyTo($record, 0)
$record[4] = 2
$ecid.CopyTo($record, 8)
$mac.CopyTo($record, 16)
$serial.CopyTo($record, 28)
$mlb.CopyTo($record, 38)
[BitConverter]::GetBytes((Get-Crc32 $record 60)).CopyTo($record, 60)
$null = Read-Identity $record

if (-not ('UniXnuYoga.IdentityFile' -as [type])) {
    Add-Type -Namespace UniXnuYoga -Name IdentityFile -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode, SetLastError=true)]
public static extern bool MoveFileEx(string source, string destination, uint flags);
'@
}
$null = [IO.Directory]::CreateDirectory($directory)
$staged = $false
try {
    $stream = [IO.File]::Open($staging, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $staged = $true
    try { $stream.Write($record, 0, 64); $stream.Flush($true) } finally { $stream.Dispose() }
    if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($staging)) -cne [Convert]::ToBase64String($record)) {
        throw 'Identity staging readback failed; the existing file was left unchanged.'
    }
    if (-not [UniXnuYoga.IdentityFile]::MoveFileEx($staging, $path, 0x9)) {
        throw (New-Object ComponentModel.Win32Exception([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
    }
} catch {
    if ($staged -and [IO.File]::Exists($staging)) {
        try { [IO.File]::Delete($staging) } catch { Write-Warning 'Could not remove EFI\UniXNU\Identity.bin.new.' }
    }
    throw
}
if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) -cne [Convert]::ToBase64String($record)) {
    throw 'Identity readback failed.'
}
Write-Output 'Verified identity file EFI\UniXNU\Identity.bin.'
