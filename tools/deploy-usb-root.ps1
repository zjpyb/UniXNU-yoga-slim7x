[CmdletBinding(DefaultParameterSetName = 'Deploy')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Deploy')][string]$Bundle,
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z]$')][string]$DataDrive,
    [Parameter(Mandatory = $true)][Guid]$EspId,
    [Parameter(Mandatory = $true, ParameterSetName = 'RecordLayout')][switch]$RecordLayout
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($PSCmdlet.ParameterSetName -eq 'RecordLayout' -and -not $RecordLayout) { throw 'Pass -RecordLayout without a value.' }

function Test-BundleVersion($Value) {
    $Value -is [string] -and $Value -cmatch '\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\+g[0-9a-f]{7}(-dirty)?\z'
}

function Get-BundleVersion($Manifest) {
    if (($Manifest.manifest_version -isnot [int] -and $Manifest.manifest_version -isnot [long]) -or
        $Manifest.manifest_version -ne 1) { throw 'Expected manifest_version 1.' }
    if (-not (Test-BundleVersion $Manifest.version) -or $Manifest.base_version -isnot [string] -or
        $Manifest.base_version -cnotmatch '\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z') {
        throw 'Invalid bundle version.'
    }
    foreach ($name in @('device_commit', 'core_commit')) {
        if ($Manifest.$name -isnot [string] -or $Manifest.$name -cnotmatch '\A[0-9a-f]{40}\z') {
            throw "Invalid $name."
        }
    }
    foreach ($name in @('device_dirty', 'core_dirty', 'dirty')) {
        if ($Manifest.$name -isnot [bool]) { throw "Invalid $name." }
    }
    if ($Manifest.dirty -ne ($Manifest.device_dirty -or $Manifest.core_dirty)) { throw 'Inconsistent dirty state.' }
    $expected = $Manifest.base_version + '+g' + $Manifest.device_commit.Substring(0, 7)
    if ($Manifest.dirty) { $expected += '-dirty' }
    if ($Manifest.version -cne $expected) { throw 'Bundle version does not match its source metadata.' }
    if ($Manifest.usb_root_extent_required -isnot [bool] -or -not $Manifest.usb_root_extent_required) {
        throw 'Expected a verified USB root ESP bundle.'
    }
    $Manifest.version
}

if (-not $RecordLayout) {
    $bundleRoot = (Resolve-Path -LiteralPath $Bundle).ProviderPath
    $manifest = Get-Content -Raw -LiteralPath (Join-Path $bundleRoot 'manifest.json') | ConvertFrom-Json
    $version = Get-BundleVersion $manifest
    if ($manifest.dirty) {
        Write-Warning "Deploying $version, packed from uncommitted sources (device: $($manifest.device_dirty), core: $($manifest.core_dirty))."
    }
}

$partition = Get-Partition -DriveLetter $DataDrive
$disk = Get-Disk -Number $partition.DiskNumber
$volume = Get-Volume -DriveLetter $DataDrive
$espRoot = '\\?\Volume{' + $EspId.ToString() + '}\'
if (-not $RecordLayout) {
    $deployment = 'Payloads\UsbRoot-' + $version
    $installed = $espRoot + 'EFI\UniXNU\' + $deployment
    if ([IO.Directory]::Exists($installed)) { throw "Deployment already exists: $installed" }
}
$esp = @(Get-Partition -DiskNumber $disk.Number | Where-Object { $_.AccessPaths -contains $espRoot })
$espVolume = @(Get-Volume | Where-Object Path -eq $espRoot)
if ($disk.BusType -ne 'USB' -or $disk.IsBoot -or $disk.IsSystem -or $disk.LogicalSectorSize -ne 512 -or
    $disk.Size / 512 -gt [uint32]::MaxValue -or $volume.FileSystem -ne 'exFAT' -or $esp.Count -ne 1 -or $espVolume.Count -ne 1 -or
    $esp[0].IsBoot -or $esp[0].IsSystem -or $esp[0].GptType -ne '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -or
    $espVolume[0].FileSystem -ne 'FAT32') {
    throw 'Expected the Yoga USB exFAT data partition and its FAT32 EFI partition on the same external disk.'
}

$media = "${DataDrive}:\UniXNU\macos-27.3-26C5035r"
$layoutPath = Join-Path $media 'usb-media-layout.json'
if ($RecordLayout) {
    if (Test-Path -LiteralPath $layoutPath) { throw 'Archive the existing media layout before recording a new one.' }
} else {
    $layout = Get-Content -Raw -LiteralPath $layoutPath | ConvertFrom-Json
}
$root = Join-Path $media 'root-windows.img'
$length = (Get-Item -LiteralPath $root).Length
Write-VolumeCache -DriveLetter $DataDrive
$clusterBytes = [uint64]$volume.AllocationUnitSize

function Get-ContiguousCluster([string]$Path, [uint64]$Length) {
    $extents = fsutil.exe file queryextents $Path | Out-String
    $records = [regex]::Matches($extents, '(?im)^\s*VCN:\s*0x([0-9a-f]+)[^\r\n]*?0x([0-9a-f]+)\s+LCN:\s*0x([0-9a-f]+)')
    # fsutil returns 1 on exFAT even when it prints full retrieval pointers.
    if ($records.Count -ne 1 -or $records[0].Groups[1].Value -ne '0' -or
        $Length -gt ([Convert]::ToUInt64($records[0].Groups[2].Value, 16) * $clusterBytes)) {
        throw "The file must occupy a single contiguous USB extent: $Path"
    }
    [Convert]::ToUInt64($records[0].Groups[3].Value, 16)
}

$lcn = Get-ContiguousCluster $root $length
$sectors = [uint64]($length / 512)
if ($clusterBytes -lt 4096 -or $length % 4096 -or
    (-not $RecordLayout -and ($layout.partition_offset -ne $partition.Offset -or
        $layout.root.sectors -ne $sectors -or $layout.root.bytes -ne $length))) {
    throw 'The live root image extent differs from the verified media layout.'
}

$header = New-Object byte[] 4096
$stream = [IO.File]::OpenRead($root)
try {
    if ($stream.Read($header, 0, $header.Length) -ne $header.Length) { throw 'Short root manifest read.' }
} finally { $stream.Dispose() }
$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    $headerHash = [BitConverter]::ToString($sha256.ComputeHash($header, 0, 4064)).Replace('-', '')
} finally { $sha256.Dispose() }
if ([Text.Encoding]::ASCII.GetString($header, 0, 8) -ne 'SHNGROOT' -or
    [BitConverter]::ToUInt64($header, 16) -ne $length -or
    [BitConverter]::ToString($header, 4064, 32).Replace('-', '') -ne $headerHash -or
    (-not $RecordLayout -and $headerHash -ne $layout.root.manifest_sha256)) {
    throw 'USB root manifest readback failed.'
}

if (-not ('UniXnuYoga.ExternalMedia' -as [type])) {
    Add-Type -Namespace UniXnuYoga -Name ExternalMedia -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode, SetLastError=true)]
public static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(string name, uint access, uint sharing,
    System.IntPtr security, uint disposition, uint flags, System.IntPtr template);
[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode, SetLastError=true)]
public static extern bool MoveFileEx(string source, string destination, uint flags);
'@
}
$handle = [UniXnuYoga.ExternalMedia]::CreateFile(('\\.\PhysicalDrive' + $disk.Number), 2147483648, 3,
    [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
if ($handle.IsInvalid) { throw 'Could not open the identified external USB disk for read-only verification.' }
$raw = [IO.FileStream]::new($handle, [IO.FileAccess]::Read, 4096, $false)
try {
    $null = $raw.Seek($partition.Offset, [IO.SeekOrigin]::Begin)
    $exfat = New-Object byte[] 512
    if ($raw.Read($exfat, 0, $exfat.Length) -ne $exfat.Length -or
        [Text.Encoding]::ASCII.GetString($exfat, 3, 8) -cne 'EXFAT   ' -or $exfat[108] -ne 9 -or
        $exfat[109] -gt 16 -or (512 -shl $exfat[109]) -ne $clusterBytes) {
        throw 'External USB exFAT geometry readback failed.'
    }
    $heap = [uint64][BitConverter]::ToUInt32($exfat, 88) * 512
    $offset = [uint64]($partition.Offset + $heap + $lcn * $clusterBytes)
    $lba = [uint64]($offset / 512)
    if ($offset % 4096 -or $offset + $length -gt $partition.Offset + $partition.Size -or
        -not $lba -or $lba + $sectors -gt [uint32]::MaxValue) { throw 'External USB root range is unsupported.' }
    if (-not $RecordLayout -and $lba -ne $layout.root.start_lba) { throw 'External USB root LBA changed.' }
    $null = $raw.Seek([int64]$offset, [IO.SeekOrigin]::Begin)
    $first = New-Object byte[] 4096
    if ($raw.Read($first, 0, $first.Length) -ne $first.Length -or
        [Convert]::ToBase64String($first) -cne [Convert]::ToBase64String($header)) {
        throw 'Raw external USB read does not match the root image file.'
    }
    if ($RecordLayout) {
        # Read every window back from the raw extent against the build report before recording it.
        $report = Get-Content -Raw -LiteralPath (Join-Path $media 'root-windows.json') | ConvertFrom-Json
        $count = [BitConverter]::ToUInt32($header, 12)
        if ($report.bytes -ne $length -or $report.manifest_sha256 -ne $headerHash -or
            [BitConverter]::ToUInt32($header, 8) -ne 1 -or $count -ne 3 -or @($report.windows).Count -ne $count) {
            throw 'The root image differs from its build report.'
        }
        $buffer = New-Object byte[] (8MB)
        for ($index = 0; $index -lt $count; $index++) {
            $entry = 24 + 128 * $index
            $name = [Text.Encoding]::ASCII.GetString($header, $entry, 32).TrimEnd([char]0)
            $windowOffset = [BitConverter]::ToUInt64($header, $entry + 32)
            $windowBytes = [BitConverter]::ToUInt64($header, $entry + 40)
            $expected = [BitConverter]::ToString($header, $entry + 56, 32).Replace('-', '')
            $window = $report.windows[$index]
            if ($window.name -cne $name -or $window.offset -ne $windowOffset -or $window.size -ne $windowBytes -or
                $window.sha256 -ne $expected -or -not $windowBytes -or $windowOffset + $windowBytes -gt $length) {
                throw "Root window $name differs from its build report."
            }
            $null = $raw.Seek([int64]($offset + $windowOffset), [IO.SeekOrigin]::Begin)
            $hash = [Security.Cryptography.SHA256]::Create()
            try {
                for ([int64]$remaining = $windowBytes; $remaining -gt 0; $remaining -= $read) {
                    $read = $raw.Read($buffer, 0, [int][Math]::Min([int64]$buffer.Length, $remaining))
                    if (-not $read) { throw "Short raw read of root window $name." }
                    $null = $hash.TransformBlock($buffer, 0, $read, $null, 0)
                }
                $null = $hash.TransformFinalBlock($buffer, 0, 0)
                if ([BitConverter]::ToString($hash.Hash).Replace('-', '') -ne $expected) {
                    throw "Raw external USB read of root window $name differs from its digest."
                }
            } finally { $hash.Dispose() }
            Write-Output "Verified raw root window $name"
        }
    } else {
        $logPath = Join-Path $media 'kernel-boot-log.bin'
        $logBlocks = 1027
        $logLength = $logBlocks * 4096
        if (-not [IO.File]::Exists($logPath)) {
            $initial = New-Object byte[] $logLength
            [Text.Encoding]::ASCII.GetBytes('YOGALOG1').CopyTo($initial, 0)
            [Guid]::NewGuid().ToByteArray().CopyTo($initial, 8)
            [BitConverter]::GetBytes([uint32]$logBlocks).CopyTo($initial, 24)
            $file = [IO.FileStream]::new($logPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
            try {
                $file.Write($initial, 0, $initial.Length)
                $file.Flush($true)
            } finally { $file.Dispose() }
        }
        if ((Get-Item -LiteralPath $logPath).Length -ne $logLength) { throw 'Unexpected log file size.' }
        $logHeader = New-Object byte[] 4096
        $file = [IO.File]::OpenRead($logPath)
        try {
            if ($file.Read($logHeader, 0, $logHeader.Length) -ne $logHeader.Length -or
                [Text.Encoding]::ASCII.GetString($logHeader, 0, 8) -cne 'YOGALOG1' -or
                [BitConverter]::ToUInt32($logHeader, 24) -ne $logBlocks) { throw 'Invalid USB log file header.' }
        } finally { $file.Dispose() }
        $logCluster = Get-ContiguousCluster $logPath $logLength
        $logOffset = [uint64]($partition.Offset + $heap + $logCluster * $clusterBytes)
        if ($logOffset % 4096 -or $logOffset + $logLength -gt $partition.Offset + $partition.Size -or
            ($logOffset -lt $offset + $length -and $offset -lt $logOffset + $logLength)) {
            throw 'USB log extent exceeds its partition or overlaps the root image.'
        }
        $null = $raw.Seek([int64]$logOffset, [IO.SeekOrigin]::Begin)
        if ($raw.Read($first, 0, $first.Length) -ne $first.Length -or
            [Convert]::ToBase64String($first) -cne [Convert]::ToBase64String($logHeader)) {
            throw 'Raw external USB read does not match the log file header.'
        }
        $logLba = [uint64]($logOffset / 512)
        $logId = [BitConverter]::ToString($logHeader, 8, 16).Replace('-', '').ToLowerInvariant()
    }
} finally { $raw.Dispose() }

if ($RecordLayout) {
    $record = [ordered]@{
        partition_offset = [uint64]$partition.Offset
        root = [ordered]@{
            start_lba = $lba
            sectors = $sectors
            bytes = [uint64]$length
            manifest_sha256 = $headerHash.ToLowerInvariant()
        }
    }
    $json = [Text.Encoding]::UTF8.GetBytes(($record | ConvertTo-Json) + "`n")
    $output = [IO.File]::Open($layoutPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $output.Write($json, 0, $json.Length)
        $output.Flush($true)
    } finally { $output.Dispose() }
    Write-Output "Recorded $layoutPath on USB disk $($disk.Number), root LBA $lba for $sectors sectors."
    return
}

$source = Join-Path $bundleRoot 'esp\EFI\UniXNU\Payloads'
$configSource = Join-Path $bundleRoot 'esp\EFI\UniXNU\unixnu.toml'
$files = @('DarwinBoot.efi', 'kernel.macho', 'kernel.macho.adt', 'kernel.macho.v3.adt', 'kernel.macho.crypto-hmac.json',
           'kernel.macho.vroot', 'scratch-data.img')
foreach ($name in $files) {
    $property = $manifest.sha256.PSObject.Properties["esp/EFI/UniXNU/Payloads/$name"]
    if (-not $property -or (Get-FileHash -LiteralPath (Join-Path $source $name)).Hash -ne $property.Value) {
        throw "Bundle digest mismatch for $name."
    }
}
$configDigest = $manifest.sha256.PSObject.Properties['esp/EFI/UniXNU/unixnu.toml'].Value
if ((Get-FileHash -LiteralPath $configSource).Hash -ne $configDigest) { throw 'Bundle menu digest mismatch.' }

$config = [IO.File]::ReadAllText($configSource)
$config = $config.Replace('Payloads/', ($deployment.Replace('\', '/') + '/'))
$storageArgs = "yoga-usb-root-lba=$lba yoga-usb-root-sectors=$sectors yoga-usb-log-lba=$logLba yoga-usb-log-id=$logId"
foreach ($entryArgs in @($manifest.boot_args, ($manifest.boot_args + ' yoga-nvram=v3'),
                         ($manifest.boot_args + ' yoga-panic-test=1'))) {
    $arg = 'args = "' + $entryArgs + '"'
    if ([regex]::Matches($config, [regex]::Escape($arg)).Count -ne 1) { throw 'Unexpected bundle boot arguments.' }
    $config = $config.Replace($arg, ('args = "' + $entryArgs + ' ' + $storageArgs + '"'))
}

$null = [IO.Directory]::CreateDirectory($installed)
foreach ($name in $files) {
    $from = Join-Path $source $name
    $to = $installed + '\' + $name
    [IO.File]::Copy($from, $to, $true)
    $verify = [IO.File]::OpenRead($to)
    try { $copied = (Get-FileHash -InputStream $verify).Hash } finally { $verify.Dispose() }
    if ($copied -ne $manifest.sha256.PSObject.Properties["esp/EFI/UniXNU/Payloads/$name"].Value) {
        throw "External EFI readback mismatch for $name."
    }
    Write-Output "Verified $name"
}

$menu = $espRoot + 'EFI\UniXNU\unixnu.toml'
$backup = $installed + '\previous-unixnu.toml'
$next = $espRoot + 'EFI\UniXNU\unixnu.' + $version + '.toml.new'
if (-not [IO.File]::Exists($backup)) { [IO.File]::Copy($menu, $backup) }
[IO.File]::WriteAllText($next, $config, (New-Object Text.UTF8Encoding($false)))
if ([IO.File]::ReadAllText($next) -cne $config) { throw 'External EFI menu staging readback failed.' }

if (-not [UniXnuYoga.ExternalMedia]::MoveFileEx($next, $menu, 0x9)) {
    throw (New-Object ComponentModel.Win32Exception([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
}
if ([IO.File]::ReadAllText($menu) -cne $config) { throw 'External EFI menu readback failed.' }
Write-Output "Verified activated boot entry $version on USB disk $($disk.Number), root LBA $lba for $sectors sectors."
Write-Output "Verified kernel-boot-log.bin at external USB LBA $logLba."
