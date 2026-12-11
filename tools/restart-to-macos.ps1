[CmdletBinding(DefaultParameterSetName = 'Restart')]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z]$')][string]$DataDrive,
    [Parameter(Mandatory = $true)][Guid]$EspId,
    [Parameter(ParameterSetName = 'Restart')][ValidateSet('xnu', 'xnu-v3', 'xnu-panic-test')][string]$Entry = 'xnu',
    [Parameter(ParameterSetName = 'Restart')][switch]$NoRestart,
    [Parameter(Mandatory = $true, ParameterSetName = 'Cancel')][switch]$CancelNextBoot,
    [Parameter(Mandatory = $true, ParameterSetName = 'Remove')][switch]$RemoveBootEntry
)

# Boots the USB UniXNU loader once through UEFI BootNext; BootOrder keeps Windows first, so the next reset returns to Windows.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($PSCmdlet.ParameterSetName -ne 'Restart' -and -not ($CancelNextBoot -or $RemoveBootEntry)) { throw 'Pass the maintenance switch without a value.' }
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run from an administrator PowerShell.' }

$partition = Get-Partition -DriveLetter $DataDrive
$disk = Get-Disk -Number $partition.DiskNumber
$volume = Get-Volume -DriveLetter $DataDrive
$espRoot = '\\?\Volume{' + $EspId.ToString() + '}\'
$esp = @(Get-Partition -DiskNumber $disk.Number | Where-Object { $_.AccessPaths -contains $espRoot })
$espVolume = @(Get-Volume | Where-Object Path -eq $espRoot)
if ($disk.BusType -ne 'USB' -or $disk.IsBoot -or $disk.IsSystem -or $disk.LogicalSectorSize -ne 512 -or
    $volume.FileSystem -ne 'exFAT' -or $esp.Count -ne 1 -or $espVolume.Count -ne 1 -or
    $esp[0].IsBoot -or $esp[0].IsSystem -or $esp[0].GptType -ne '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -or
    $espVolume[0].FileSystem -ne 'FAT32') {
    throw 'Expected the Yoga USB exFAT data partition and its FAT32 EFI partition on the same external disk.'
}

if (-not ('UniXnuYoga.FirmwareBoot' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace UniXnuYoga {
    public static class FirmwareBoot {
        const string GlobalVariable = "{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";
        [StructLayout(LayoutKind.Sequential, Pack=4)] struct Privilege { public uint Count; public long Luid; public uint Attributes; }
        [DllImport("advapi32.dll", SetLastError=true)]
        static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern bool LookupPrivilegeValue(string system, string name, out long luid);
        [DllImport("advapi32.dll", SetLastError=true)]
        static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref Privilege state, uint size, IntPtr previous, IntPtr returned);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern uint GetFirmwareEnvironmentVariableExW(string name, string guid, byte[] data, uint size, out uint attributes);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern bool SetFirmwareEnvironmentVariableExW(string name, string guid, byte[] data, uint size, uint attributes);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        public static extern SafeFileHandle CreateFile(string name, uint access, uint sharing, IntPtr security, uint disposition,
            uint flags, IntPtr template);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        public static extern bool MoveFileEx(string source, string destination, uint flags);

        public static void EnablePrivilege() {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) throw new Win32Exception();
            try {
                Privilege state = new Privilege { Count = 1, Attributes = 2 };
                if (!LookupPrivilegeValue(null, "SeSystemEnvironmentPrivilege", out state.Luid)) throw new Win32Exception();
                bool adjusted = AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero);
                int error = Marshal.GetLastWin32Error();
                if (!adjusted || error != 0) throw new Win32Exception(error);
            } finally { CloseHandle(token); }
        }

        // null when the variable does not exist.
        public static byte[] Read(string name) {
            byte[] data = new byte[65536];
            uint attributes;
            uint size = GetFirmwareEnvironmentVariableExW(name, GlobalVariable, data, (uint)data.Length, out attributes);
            if (size == 0) {
                int error = Marshal.GetLastWin32Error();
                if (error == 203) return null;
                throw new Win32Exception(error, "Reading UEFI " + name);
            }
            Array.Resize(ref data, (int)size);
            return data;
        }

        // null deletes the variable. Every write is read back.
        public static void Write(string name, byte[] data) {
            if (!SetFirmwareEnvironmentVariableExW(name, GlobalVariable, data, data == null ? 0 : (uint)data.Length, 7))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Writing UEFI " + name);
            if (!Same(Read(name), data)) throw new IOException("UEFI " + name + " readback differs.");
        }

        public static bool Same(byte[] a, byte[] b) {
            if (a == null || b == null) return a == b;
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
            return true;
        }

        // EFI_LOAD_OPTION: active, HD(GPT partition)/File(path)/End.
        public static byte[] LoadOption(string description, uint number, ulong startLba, ulong sizeLba, Guid partition, string path) {
            byte[] file = Encoding.Unicode.GetBytes(path + "\0");
            using (MemoryStream stream = new MemoryStream())
            using (BinaryWriter writer = new BinaryWriter(stream)) {
                writer.Write((uint)1);
                writer.Write((ushort)(42 + 4 + file.Length + 4));
                writer.Write(Encoding.Unicode.GetBytes(description + "\0"));
                writer.Write((byte)4); writer.Write((byte)1); writer.Write((ushort)42);
                writer.Write(number); writer.Write(startLba); writer.Write(sizeLba); writer.Write(partition.ToByteArray());
                writer.Write((byte)2); writer.Write((byte)2);
                writer.Write((byte)4); writer.Write((byte)4); writer.Write((ushort)(4 + file.Length)); writer.Write(file);
                writer.Write((byte)0x7f); writer.Write((byte)0xff); writer.Write((ushort)4);
                return stream.ToArray();
            }
        }

        // The GPT partition and file an active load option starts; Guid.Empty when it is inactive or names no GPT partition.
        public static Guid Target(byte[] option, out string file) {
            file = "";
            if (option == null || option.Length < 8 || (BitConverter.ToUInt32(option, 0) & 1) == 0) return Guid.Empty;
            int at = 6;
            while (at + 1 < option.Length && (option[at] != 0 || option[at + 1] != 0)) at += 2;
            at += 2;
            int end = at + BitConverter.ToUInt16(option, 4);
            if (end > option.Length) return Guid.Empty;
            Guid partition = Guid.Empty;
            while (at + 4 <= end) {
                int length = BitConverter.ToUInt16(option, at + 2);
                if (length < 4 || at + length > end || option[at] == 0x7f) break;
                if (option[at] == 4 && option[at + 1] == 1 && length == 42 && option[at + 40] == 2 && option[at + 41] == 2) {
                    byte[] guid = new byte[16];
                    Buffer.BlockCopy(option, at + 24, guid, 0, 16);
                    partition = new Guid(guid);
                } else if (option[at] == 4 && option[at + 1] == 4) {
                    file += Encoding.Unicode.GetString(option, at + 4, length - 4).TrimEnd('\0');
                }
                at += length;
            }
            return partition;
        }
    }
}
'@
}

function Read-Boot([int]$Number) { [UniXnuYoga.FirmwareBoot]::Read(('Boot{0:X4}' -f $Number)) }

$option = [UniXnuYoga.FirmwareBoot]::LoadOption('UniXNU Yoga USB', $esp[0].PartitionNumber, [uint64]($esp[0].Offset / 512),
    [uint64]($esp[0].Size / 512), [Guid]$esp[0].Guid, '\EFI\BOOT\BOOTAA64.EFI')
[UniXnuYoga.FirmwareBoot]::EnablePrivilege()
$order = [UniXnuYoga.FirmwareBoot]::Read('BootOrder')
if (-not $order -or $order.Length % 2) { throw 'UEFI BootOrder is absent or invalid.' }
$ordered = @(for ($i = 0; $i -lt $order.Length; $i += 2) { [int][BitConverter]::ToUInt16($order, $i) })
# The tool's own entry lives below Boot0100, outside BootOrder.
$number = $null
$free = $null
for ($candidate = 0; $candidate -lt 0x100 -and $null -eq $number; $candidate++) {
    $value = Read-Boot $candidate
    if ([UniXnuYoga.FirmwareBoot]::Same($value, $option)) { $number = $candidate }
    elseif ($null -eq $value -and $null -eq $free -and $ordered -notcontains $candidate) { $free = $candidate }
}
$pending = [UniXnuYoga.FirmwareBoot]::Read('BootNext')
$ours = $null -ne $number -and $null -ne $pending -and $pending.Length -eq 2 -and [BitConverter]::ToUInt16($pending, 0) -eq $number
if ($null -ne $pending -and -not $ours -and $PSCmdlet.ParameterSetName -ne 'Restart') {
    throw 'The pending UEFI BootNext is not the UniXNU USB entry; nothing was changed.'
}

if ($CancelNextBoot -or $RemoveBootEntry) {
    if ($ours) { [UniXnuYoga.FirmwareBoot]::Write('BootNext', $null); Write-Output 'Cancelled the UniXNU USB one-time boot.' }
    else { Write-Output 'No UniXNU USB one-time boot is pending.' }
    if ($RemoveBootEntry -and $null -ne $number) {
        if ($ordered -contains $number) { throw ('Boot{0:X4} is in BootOrder; remove it in the firmware setup.' -f $number) }
        [UniXnuYoga.FirmwareBoot]::Write(('Boot{0:X4}' -f $number), $null)
        Write-Output ('Removed Boot{0:X4}.' -f $number)
    }
    return
}

if ($null -ne $pending -and -not $ours) { throw 'Another UEFI one-time boot (BootNext) is pending.' }
if (Confirm-SecureBootUEFI) { throw 'Secure Boot is on; the firmware would refuse the unsigned UniXNU loader.' }
$systemDisk = Get-Disk -Number (Get-Partition -DriveLetter $env:SystemDrive[0]).DiskNumber
$systemEsp = @(Get-Partition -DiskNumber $systemDisk.Number | Where-Object IsSystem)
$windowsFile = ''
if ($systemDisk.BusType -eq 'USB' -or $systemEsp.Count -ne 1 -or
    [UniXnuYoga.FirmwareBoot]::Target((Read-Boot $ordered[0]), [ref]$windowsFile) -ne [Guid]$systemEsp[0].Guid -or
    $windowsFile -ne '\EFI\Microsoft\Boot\bootmgfw.efi') {
    throw 'The first UEFI BootOrder entry must be Windows Boot Manager on the internal disk, so a reset returns to Windows.'
}

$media = "${DataDrive}:\UniXNU\macos-27.3-26C5035r"
$log = Join-Path $media 'kernel-boot-log.bin'
$menu = $espRoot + 'EFI\UniXNU\unixnu.toml'
$bootLog = $espRoot + 'EFI\UniXNU\yoga-boot.log'
if (-not [IO.File]::Exists($espRoot + 'EFI\BOOT\BOOTAA64.EFI')) { throw 'The USB EFI partition has no UniXNU loader.' }
$oldMenu = [IO.File]::ReadAllText($menu)
$block = @([regex]::Split($oldMenu, '(?m)^\[\[entry\]\]\r?$') | Where-Object { $_ -match ('(?m)^id = "' + $Entry + '"\r?$') })
$entryArgs = if ($block.Count -eq 1) { [regex]::Match($block[0], '(?m)^args = "([^"]*)"\r?$').Groups[1].Value }
$defaults = [regex]::Matches($oldMenu, '(?m)^default = "[^"]*"(?=\r?$)')
if (-not $entryArgs -or $defaults.Count -ne 1) { throw "The USB menu has no single $Entry entry or default line." }
function Get-EntryArg([string]$Name) {
    $found = [regex]::Matches($entryArgs, '(?:^| )' + [regex]::Escape($Name) + '=(\S+)')
    if ($found.Count -ne 1) { throw "The $Entry entry needs exactly one $Name; redeploy the media." }
    $found[0].Groups[1].Value
}

# The kernel writes the log at the extent recorded at deployment: the file must not have moved since.
$logLength = 1027 * 4096
$clusterBytes = [uint64]$volume.AllocationUnitSize
Write-VolumeCache -DriveLetter $DataDrive
$extents = fsutil.exe file queryextents $log | Out-String
$records = [regex]::Matches($extents, '(?im)^\s*VCN:\s*0x([0-9a-f]+)[^\r\n]*?0x([0-9a-f]+)\s+LCN:\s*0x([0-9a-f]+)')
if ((Get-Item -LiteralPath $log).Length -ne $logLength -or $records.Count -ne 1 -or $records[0].Groups[1].Value -ne '0' -or
    $logLength -gt ([Convert]::ToUInt64($records[0].Groups[2].Value, 16) * $clusterBytes)) {
    throw 'kernel-boot-log.bin is no longer one contiguous extent of the deployed size; redeploy the media.'
}
$logHeader = New-Object byte[] 4096
$file = [IO.File]::OpenRead($log)
try { $read = $file.Read($logHeader, 0, $logHeader.Length) } finally { $file.Dispose() }
$handle = [UniXnuYoga.FirmwareBoot]::CreateFile(('\\.\PhysicalDrive' + $disk.Number), 2147483648, 3, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
if ($handle.IsInvalid) { throw 'Could not open the external USB disk for read-only verification.' }
$raw = [IO.FileStream]::new($handle, [IO.FileAccess]::Read, 4096, $false)
try {
    $boot = New-Object byte[] 512
    $null = $raw.Seek($partition.Offset, [IO.SeekOrigin]::Begin)
    if ($raw.Read($boot, 0, $boot.Length) -ne $boot.Length -or [Text.Encoding]::ASCII.GetString($boot, 3, 8) -cne 'EXFAT   ' -or
        (512 -shl $boot[109]) -ne $clusterBytes) { throw 'External USB exFAT geometry readback failed.' }
    $logOffset = [uint64]($partition.Offset + [uint64][BitConverter]::ToUInt32($boot, 88) * 512 +
        [Convert]::ToUInt64($records[0].Groups[3].Value, 16) * $clusterBytes)
    $first = New-Object byte[] 4096
    $null = $raw.Seek([int64]$logOffset, [IO.SeekOrigin]::Begin)
    if ($read -ne 4096 -or [Text.Encoding]::ASCII.GetString($logHeader, 0, 8) -cne 'YOGALOG1' -or
        $raw.Read($first, 0, $first.Length) -ne $first.Length -or -not [UniXnuYoga.FirmwareBoot]::Same($first, $logHeader) -or
        [uint64](Get-EntryArg 'yoga-usb-log-lba') -ne $logOffset / 512 -or
        (Get-EntryArg 'yoga-usb-log-id') -cne [BitConverter]::ToString($logHeader, 8, 16).Replace('-', '').ToLowerInvariant()) {
        throw 'kernel-boot-log.bin no longer matches the extent the boot menu names; redeploy the media.'
    }
} finally { $raw.Dispose() }

# The next boot overwrites both log slots and appends to yoga-boot.log: keep this run's evidence first.
$archive = Join-Path $env:ProgramData ('UniXNU\logs\' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
$null = [IO.Directory]::CreateDirectory($archive)
foreach ($source in @($log, $bootLog, $menu)) {
    if (-not [IO.File]::Exists($source)) { Write-Output "Not present yet: $source"; continue }
    $target = Join-Path $archive ([IO.Path]::GetFileName($source))
    [IO.File]::Copy($source, $target)
    if (-not [UniXnuYoga.FirmwareBoot]::Same([IO.File]::ReadAllBytes($source), [IO.File]::ReadAllBytes($target))) {
        throw "Archive readback failed: $target"
    }
}
Write-Output "Archived the USB logs in $archive"

function Set-Menu([string]$Text) {
    $next = $menu + '.new'
    [IO.File]::WriteAllText($next, $Text, (New-Object Text.UTF8Encoding($false)))
    if ([IO.File]::ReadAllText($next) -cne $Text) { throw 'USB menu staging readback failed.' }
    if (-not [UniXnuYoga.FirmwareBoot]::MoveFileEx($next, $menu, 0x9)) {
        throw (New-Object ComponentModel.Win32Exception([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
    }
    if ([IO.File]::ReadAllText($menu) -cne $Text) { throw 'USB menu readback failed.' }
}

$newMenu = $oldMenu.Remove($defaults[0].Index, $defaults[0].Length).Insert($defaults[0].Index, 'default = "' + $Entry + '"')
$menuChanged = $false
$created = $false
$nextSet = $false
try {
    if ($newMenu -cne $oldMenu) { $menuChanged = $true; Set-Menu $newMenu }
    if ($null -eq $number) {
        if ($null -eq $free) { throw 'No free UEFI Boot#### below Boot0100.' }
        $number = $free
        $created = $true
        [UniXnuYoga.FirmwareBoot]::Write(('Boot{0:X4}' -f $number), $option)
    }
    if (-not [UniXnuYoga.FirmwareBoot]::Same([UniXnuYoga.FirmwareBoot]::Read('BootOrder'), $order)) {
        throw 'The firmware changed BootOrder when the UniXNU entry was written; the entry and the old BootOrder are being restored.'
    }
    $nextSet = $true
    [UniXnuYoga.FirmwareBoot]::Write('BootNext', [BitConverter]::GetBytes([uint16]$number))
    Write-Output ('BootNext = Boot{0:X4} (UniXNU Yoga USB), menu default {1}.' -f $number, $Entry)
    if ($NoRestart) {
        Write-Output 'The next restart boots the USB disk once. Undo with the same -DataDrive and -EspId plus -CancelNextBoot.'
        return
    }
    shutdown.exe /r /t 0
    if ($LASTEXITCODE -ne 0) { throw "shutdown.exe failed with exit code $LASTEXITCODE." }
} catch {
    $failure = $_
    if ($nextSet) {
        try { [UniXnuYoga.FirmwareBoot]::Write('BootNext', $null) } catch { Write-Warning "BootNext was not cleared: $_" }
    }
    if ($created) {
        try { [UniXnuYoga.FirmwareBoot]::Write(('Boot{0:X4}' -f $number), $null) }
        catch { Write-Warning ('Boot{0:X4} was not removed: {1}' -f $number, $_) }
        try {
            if (-not [UniXnuYoga.FirmwareBoot]::Same([UniXnuYoga.FirmwareBoot]::Read('BootOrder'), $order)) {
                [UniXnuYoga.FirmwareBoot]::Write('BootOrder', $order)
            }
        } catch { Write-Warning "BootOrder was not restored; check that Windows is first with bcdedit /enum firmware: $_" }
    }
    if ($menuChanged) {
        try { Set-Menu $oldMenu } catch { Write-Warning "The USB menu default was not restored: $_" }
    }
    throw $failure
}
