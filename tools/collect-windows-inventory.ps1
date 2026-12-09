#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$DestinationRoot,
    [ValidateSet('Unknown', 'LeftRear', 'LeftFront', 'Right')][string]$OutputPort = 'Unknown',
    [switch]$MapUsbPorts,
    [string]$AcpiDump
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($PSVersionTable.PSVersion.Major -ne 5 -or -not [Environment]::Is64BitProcess) { throw 'Run from 64-bit Windows PowerShell 5.1.' }

$started = [DateTime]::UtcNow
$destination = [IO.Path]::GetFullPath($DestinationRoot)
if ($destination -notmatch '^[A-Za-z]:\\') { throw 'Choose a folder on a lettered external drive.' }
$letter = $destination.Substring(0, 1)
$targetDisk = Get-Partition -DriveLetter $letter | Get-Disk
$systemDisk = Get-Partition -DriveLetter $env:SystemDrive.Substring(0, 1) | Get-Disk
if ($targetDisk.Number -eq $systemDisk.Number -or $targetDisk.IsBoot -or $targetDisk.IsSystem) {
    throw 'Write the inventory to an external disk, not the Windows disk.'
}
$out = Join-Path $destination ('yoga-83ed-' + $started.ToString('yyyyMMdd-HHmmss'))
if (Test-Path -LiteralPath $out) { throw "$out already exists." }
[void][IO.Directory]::CreateDirectory($out)

$utf8 = New-Object Text.UTF8Encoding($false)
$issues = New-Object 'Collections.Generic.List[object]'
$commands = New-Object 'Collections.Generic.List[string]'
$tokens = @{}
$hashes = @{}
$privateNames = @(@($env:USERNAME, $env:COMPUTERNAME) | Where-Object { $_ } | Select-Object -Unique)
$excluded = @('MSDM', 'SLIC')
$rightMmio = [uint64]0x0a000000

function OutPath([string]$Name) {
    $path = Join-Path $out $Name
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
    $path
}
function WriteJson([string]$Name, $Value) { [IO.File]::WriteAllText((OutPath $Name), (ConvertTo-Json -InputObject $Value -Depth 32), $utf8) }
function WriteBytes([string]$Name, [byte[]]$Value) { [IO.File]::WriteAllBytes((OutPath $Name), $Value) }
function ArtifactHash([string]$Name) {
    if (-not $hashes.ContainsKey($Name)) { $hashes[$Name] = (Get-FileHash -LiteralPath (Join-Path $out $Name) -Algorithm SHA256).Hash }
    $hashes[$Name]
}
function Hex($Value) { if ($null -eq $Value) { $null } else { '0x{0:X}' -f [uint64]$Value } }
function Token([string]$Id) {
    if (-not $Id) { return $null }
    if (-not $tokens.ContainsKey($Id)) { $tokens[$Id] = 'dev{0:D5}' -f ($tokens.Count + 1) }
    $tokens[$Id]
}
function Redact([string]$Text) {
    $Text = $Text -replace '(?i)[A-Z]:\\Users\\[^\\\s"<>]+', '%USERPROFILE%'
    foreach ($name in $privateNames) { $Text = [regex]::Replace($Text, '(?i)(?<![\w-])' + [regex]::Escape($name) + '(?![\w-])', '[name]') }
    $Text -replace '(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])', '[mac]'
}
function AddIssue([string]$Area, [string]$Reason, $Failure) {
    $detail = $null
    if ($Failure) { $detail = Redact $Failure.Exception.Message }
    $issues.Add([pscustomobject]@{ Area = $Area; Reason = $Reason; Detail = $detail })
}
function Step([string]$Name, [scriptblock]$Action) {
    Write-Host "== $Name"
    try { & $Action } catch { AddIssue $Name 'step-incomplete' $_ }
}
function Cim([string]$Class, [string[]]$Properties, [string]$Namespace = 'root\cimv2') {
    $commands.Add("Get-CimInstance -Namespace $Namespace -ClassName $Class")
    try { @(Get-CimInstance -Namespace $Namespace -ClassName $Class | Select-Object -Property $Properties) }
    catch { AddIssue $Class 'provider-unavailable' $_; @() }
}
function ExportCim([string]$Name, [string]$Class, [string[]]$Properties, [string]$Namespace = 'root\cimv2') {
    $rows = @(Cim $Class $Properties $Namespace)
    if (-not $rows.Count) { AddIssue $Class 'no-data' }
    WriteJson $Name $rows
}

$compilerParameters = New-Object System.CodeDom.Compiler.CompilerParameters
$compilerParameters.GenerateInMemory = $true
$compilerParameters.TempFiles = New-Object System.CodeDom.Compiler.TempFileCollection -ArgumentList $out
$compilerParameters.ReferencedAssemblies.AddRange([string[]]@('System.dll', 'System.Core.dll'))
Add-Type -CompilerParameters $compilerParameters -TypeDefinition @'
using System;
using System.Text;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace YogaInventory {
    public class RegistryBlob { public uint Type; public byte[] Data; }
    public class Failure { public string Object, Operation; public int Code; }
    public class Controller { public string Id, PnpId, RootHub; }
    public class Hub {
        public string Id, PnpId, Controller, ParentHub, SymbolicLink;
        public int ParentPort, PortCount; public bool IsRoot;
        public uint? HubType, CapabilityFlags; public bool? BusPowered;
    }
    public class Descriptor { public ushort VID, PID; public byte Class, SubClass, Protocol; }
    public class Protocols {
        public bool Usb110, Usb200, Usb300, OperatingSuperSpeed, CapableSuperSpeed, OperatingSuperSpeedPlus, CapableSuperSpeedPlus;
        public uint RawProtocols, RawFlags;
    }
    public class Connector {
        public int CompanionIndex, CompanionPortNumber;
        public string CompanionHub, CompanionHubSymbolicLinkName;
        public bool UserConnectable, DebugCapable, MultipleCompanions, TypeC;
        public uint RawProperties;
    }
    public class Port {
        public string Hub, ChildHub, DriverKey, Speed;
        public int Number; public uint? ConnectionStatus; public byte? RawSpeed; public bool? DeviceIsHub;
        public Descriptor Device; public Protocols Protocols;
        public List<Connector> Connectors = new List<Connector>();
        public List<Failure> Errors = new List<Failure>();
    }
    public class Snapshot {
        public List<Controller> Controllers = new List<Controller>();
        public List<Hub> Hubs = new List<Hub>();
        public List<Port> Ports = new List<Port>();
        public List<Failure> Errors = new List<Failure>();
    }

    public static class Native {
        const uint ACPI = 0x41435049;
        static Guid HostGuid = new Guid("3abf6f2d-71c4-462a-8a92-1e6861e6af27");
        static Guid HubGuid = new Guid("f18a0e88-c30c-11d0-8815-00a0c906bed8");
        static Dictionary<string, string> HubIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        static Dictionary<string, string> HostIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        [StructLayout(LayoutKind.Sequential)] struct InterfaceData { public uint Size; public Guid Class; public uint Flags; public UIntPtr Reserved; }
        [StructLayout(LayoutKind.Sequential)] struct DeviceData { public uint Size; public Guid Class; public uint DevInst; public UIntPtr Reserved; }
        class Interface { public string Path, PnpId; }
        class Reply { public byte[] Data; public int Bytes, Error; }
        class Work { public string Path, Controller, Parent; public int Port; public bool Root; }

        [DllImport("kernel32.dll", SetLastError = true)] static extern uint EnumSystemFirmwareTables(uint provider, [Out] byte[] buffer, uint size);
        [DllImport("kernel32.dll", SetLastError = true)] static extern uint GetSystemFirmwareTable(uint provider, uint id, [Out] byte[] buffer, uint size);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool DeviceIoControl(SafeFileHandle file, uint code, byte[] input, int inputSize, [Out] byte[] output, int outputSize, out int returned, IntPtr overlapped);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr SetupDiGetClassDevsW(ref Guid guid, IntPtr enumerator, IntPtr parent, uint flags);
        [DllImport("setupapi.dll", SetLastError = true)] static extern bool SetupDiEnumDeviceInterfaces(IntPtr set, IntPtr device, ref Guid guid, uint index, ref InterfaceData data);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool SetupDiGetDeviceInterfaceDetailW(IntPtr set, ref InterfaceData data, IntPtr detail, uint size, out uint required, ref DeviceData device);
        [DllImport("setupapi.dll")] static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] static extern uint CM_Get_Device_IDW(uint devInst, StringBuilder id, uint length, uint flags);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool SetupGetInfDriverStoreLocationW(string inf, IntPtr platform, string locale, StringBuilder output, uint size, out uint required);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegOpenKeyExW(IntPtr key, string subkey, uint options, uint access, out IntPtr result);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegQueryValueExW(IntPtr key, string name, IntPtr reserved, out uint type, [Out] byte[] data, ref uint size);
        [DllImport("advapi32.dll")] static extern int RegCloseKey(IntPtr key);

        // .NET returns null for REG_RESOURCE_LIST and related types, so read them raw.
        public static RegistryBlob RegistryBytes(string key, string name) {
            IntPtr handle;
            int error = RegOpenKeyExW(new IntPtr(unchecked((int)0x80000002)), key, 0, 0x20119, out handle);
            if (error == 2 || error == 3) return null;
            if (error != 0) throw new Win32Exception(error);
            try {
                uint type, size = 0;
                error = RegQueryValueExW(handle, name, IntPtr.Zero, out type, null, ref size);
                if (error == 2) return null;
                if (error != 0) throw new Win32Exception(error);
                byte[] data = new byte[size];
                error = RegQueryValueExW(handle, name, IntPtr.Zero, out type, data, ref size);
                if (error != 0) throw new Win32Exception(error);
                if (size != data.Length) Array.Resize(ref data, (int)size);
                return new RegistryBlob { Type = type, Data = data };
            } finally { RegCloseKey(handle); }
        }
        public static string OriginalInf(string inf) {
            StringBuilder result = new StringBuilder(32768); uint needed;
            if (!SetupGetInfDriverStoreLocationW(inf, IntPtr.Zero, null, result, 32768, out needed)) throw new Win32Exception();
            return result.ToString();
        }
        public static string[] AcpiSignatures() {
            uint size = EnumSystemFirmwareTables(ACPI, null, 0);
            if (size == 0) throw new Win32Exception();
            byte[] data = new byte[size];
            uint count = EnumSystemFirmwareTables(ACPI, data, size);
            if (count == 0 || count > size || count % 4 != 0) throw new Win32Exception(13);
            List<string> result = new List<string>();
            for (int i = 0; i < count; i += 4) result.Add(Encoding.ASCII.GetString(data, i, 4));
            return result.ToArray();
        }
        public static byte[] Acpi(string signature) {
            uint id = BitConverter.ToUInt32(Encoding.ASCII.GetBytes(signature), 0);
            uint size = GetSystemFirmwareTable(ACPI, id, null, 0);
            if (size == 0) throw new Win32Exception();
            byte[] data = new byte[size];
            uint count = GetSystemFirmwareTable(ACPI, id, data, size);
            if (count == 0 || count > size) throw new Win32Exception(13);
            if (count != size) Array.Resize(ref data, (int)count);
            return data;
        }

        static void Fail(List<Failure> list, string obj, string operation, int code) {
            list.Add(new Failure { Object = obj, Operation = operation, Code = code });
        }
        static List<Interface> Interfaces(Guid guid, List<Failure> errors) {
            List<Interface> result = new List<Interface>();
            IntPtr set = SetupDiGetClassDevsW(ref guid, IntPtr.Zero, IntPtr.Zero, 0x12);
            if (set == new IntPtr(-1)) { Fail(errors, "interfaces", "SetupDiGetClassDevs", Marshal.GetLastWin32Error()); return result; }
            try {
                for (uint index = 0; ; index++) {
                    InterfaceData item = new InterfaceData(); item.Size = (uint)Marshal.SizeOf(typeof(InterfaceData));
                    if (!SetupDiEnumDeviceInterfaces(set, IntPtr.Zero, ref guid, index, ref item)) {
                        int code = Marshal.GetLastWin32Error();
                        if (code != 259) Fail(errors, "interfaces", "SetupDiEnumDeviceInterfaces", code);
                        break;
                    }
                    DeviceData device = new DeviceData(); device.Size = (uint)Marshal.SizeOf(typeof(DeviceData)); uint required;
                    SetupDiGetDeviceInterfaceDetailW(set, ref item, IntPtr.Zero, 0, out required, ref device);
                    if (required < 8) { Fail(errors, "interfaces", "interface-detail-size", 13); continue; }
                    IntPtr detail = Marshal.AllocHGlobal(checked((int)required));
                    try {
                        Marshal.WriteInt32(detail, IntPtr.Size == 8 ? 8 : 6);
                        if (!SetupDiGetDeviceInterfaceDetailW(set, ref item, detail, required, out required, ref device)) {
                            Fail(errors, "interfaces", "SetupDiGetDeviceInterfaceDetail", Marshal.GetLastWin32Error()); continue;
                        }
                        StringBuilder id = new StringBuilder(32768);
                        uint status = CM_Get_Device_IDW(device.DevInst, id, 32768, 0);
                        if (status != 0) Fail(errors, "interfaces", "CM_Get_Device_ID", (int)status);
                        result.Add(new Interface { Path = Marshal.PtrToStringUni(IntPtr.Add(detail, 4)), PnpId = status == 0 ? id.ToString() : null });
                    } finally { Marshal.FreeHGlobal(detail); }
                }
            } finally { SetupDiDestroyDeviceInfoList(set); }
            return result;
        }
        static string Key(string path) {
            if (path.StartsWith("\\\\?\\", StringComparison.Ordinal) || path.StartsWith("\\??\\", StringComparison.Ordinal)) path = path.Substring(4);
            return path.TrimEnd('\0').ToUpperInvariant();
        }
        static string Id(Dictionary<string, string> map, string path, string prefix) {
            string key = Key(path), id;
            if (!map.TryGetValue(key, out id)) { id = prefix + (map.Count + 1).ToString("D4"); map.Add(key, id); }
            return id;
        }
        static string HubId(string path) { return Id(HubIds, path, "hub"); }
        // Keeps the interface class and hardware ID of a hub link but replaces its instance segment.
        static string PublicLink(string path) {
            if (String.IsNullOrEmpty(path)) return null;
            string[] parts = Key(path).Split('#');
            if (parts.Length < 3) return HubId(path);
            parts[2] = HubId(path);
            return "\\\\?\\" + String.Join("#", parts);
        }
        static SafeFileHandle Open(string path) {
            string link = "\\\\?\\" + Key(path);
            SafeFileHandle handle = CreateFileW(link, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
            // Some hubs, as in USBView, open only with GENERIC_WRITE; every IOCTL issued below is a GET.
            if (handle.IsInvalid) { handle.Dispose(); handle = CreateFileW(link, 0x40000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero); }
            return handle;
        }
        static Reply Call(SafeFileHandle file, uint function, byte[] input, int size) {
            Reply result = new Reply(); result.Data = new byte[size];
            bool ok = DeviceIoControl(file, 0x220000u | (function << 2), input, input == null ? 0 : input.Length, result.Data, size, out result.Bytes, IntPtr.Zero);
            result.Error = ok ? 0 : Marshal.GetLastWin32Error();
            return result;
        }
        static uint U32(byte[] data, int offset) { return BitConverter.ToUInt32(data, offset); }
        static ushort U16(byte[] data, int offset) { return BitConverter.ToUInt16(data, offset); }
        static void Put(byte[] data, int offset, uint value) { Array.Copy(BitConverter.GetBytes(value), 0, data, offset, 4); }
        static Reply Variable(SafeFileHandle file, uint function, byte[] input, int lengthOffset) {
            Reply reply = Call(file, function, input, 4096);
            uint needed = U32(reply.Data, lengthOffset);
            if (needed > reply.Data.Length) reply = Call(file, function, input, checked((int)needed));
            return reply;
        }
        static string Name(Reply reply, int offset) {
            int size = Math.Min(reply.Bytes, reply.Data.Length) - offset;
            return size > 0 ? Encoding.Unicode.GetString(reply.Data, offset, size & ~1).TrimEnd('\0') : "";
        }
        static byte[] Request(int bytes, int port) { byte[] request = new byte[bytes]; Put(request, 0, (uint)port); return request; }
        static void Enqueue(Queue<Work> queue, HashSet<string> queued, string path, string controller, string parent, int port, bool root) {
            if (queued.Add(Key(path))) queue.Enqueue(new Work { Path = path, Controller = controller, Parent = parent, Port = port, Root = root });
        }
        static int Code(Reply reply) { return reply.Error == 0 ? 13 : reply.Error; }

        public static Snapshot Usb() {
            Snapshot snapshot = new Snapshot();
            List<Interface> hubs = Interfaces(HubGuid, snapshot.Errors);
            Dictionary<string, string> pnp = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (Interface hub in hubs) pnp[Key(hub.Path)] = hub.PnpId;
            Queue<Work> queue = new Queue<Work>();
            HashSet<string> queued = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Interface host in Interfaces(HostGuid, snapshot.Errors)) {
                Controller controller = new Controller { Id = Id(HostIds, host.Path, "hc"), PnpId = host.PnpId };
                snapshot.Controllers.Add(controller);
                using (SafeFileHandle file = Open(host.Path)) {
                    if (file.IsInvalid) { Fail(snapshot.Errors, controller.Id, "open-controller", Marshal.GetLastWin32Error()); continue; }
                    Reply root = Variable(file, 258, null, 0);
                    string name = root.Error == 0 ? Name(root, 4) : "";
                    if (name.Length == 0) { Fail(snapshot.Errors, controller.Id, "GET_ROOT_HUB_NAME", Code(root)); continue; }
                    controller.RootHub = HubId(name);
                    Enqueue(queue, queued, name, controller.Id, null, 0, true);
                }
            }
            // Hubs not reached from a controller are still enumerated; their controller is resolved from PnP ancestry.
            bool orphans = false;
            for (;;) {
                if (queue.Count == 0) {
                    if (orphans) break;
                    orphans = true;
                    foreach (Interface hub in hubs) Enqueue(queue, queued, hub.Path, null, null, 0, false);
                    if (queue.Count == 0) break;
                }
                Work work = queue.Dequeue();
                Hub item = new Hub { Id = HubId(work.Path), Controller = work.Controller, ParentHub = work.Parent, ParentPort = work.Port, IsRoot = work.Root, SymbolicLink = PublicLink(work.Path) };
                pnp.TryGetValue(Key(work.Path), out item.PnpId);
                snapshot.Hubs.Add(item);
                using (SafeFileHandle file = Open(work.Path)) {
                    if (file.IsInvalid) { Fail(snapshot.Errors, item.Id, "open-hub", Marshal.GetLastWin32Error()); continue; }
                    Reply node = Call(file, 258, new byte[76], 76);
                    if (node.Error == 0 && node.Bytes >= 76) { item.PortCount = node.Data[6]; item.BusPowered = node.Data[75] != 0; }
                    else Fail(snapshot.Errors, item.Id, "GET_NODE_INFORMATION", Code(node));
                    Reply extended = Call(file, 277, new byte[4096], 4096);
                    if (extended.Error == 0 && extended.Bytes >= 6) {
                        item.HubType = U32(extended.Data, 0);
                        item.IsRoot = item.IsRoot || item.HubType == 1;
                        item.PortCount = Math.Max(item.PortCount, U16(extended.Data, 4));
                    }
                    else Fail(snapshot.Errors, item.Id, "GET_HUB_INFORMATION_EX", Code(extended));
                    Reply caps = Call(file, 276, new byte[4], 4);
                    if (caps.Error == 0 && caps.Bytes >= 4) item.CapabilityFlags = U32(caps.Data, 0);
                    else Fail(snapshot.Errors, item.Id, "GET_HUB_CAPABILITIES_EX", Code(caps));
                    for (int number = 1; number <= item.PortCount; number++) {
                        Port port = new Port { Hub = item.Id, Number = number };
                        string where = item.Id + ":" + number;
                        snapshot.Ports.Add(port);
                        Reply connection = Call(file, 274, Request(4096, number), 4096);
                        if (connection.Error == 0 && connection.Bytes >= 35) {
                            byte[] b = connection.Data;
                            port.ConnectionStatus = U32(b, 31); port.RawSpeed = b[23]; port.DeviceIsHub = b[24] != 0;
                            if (port.ConnectionStatus == 1) {
                                string[] speeds = { "LowSpeed", "FullSpeed", "HighSpeed", "SuperSpeed" };
                                port.Speed = b[23] < speeds.Length ? speeds[b[23]] : "Unknown";
                                port.Device = new Descriptor { VID = U16(b, 12), PID = U16(b, 14), Class = b[8], SubClass = b[9], Protocol = b[10] };
                            }
                        } else Fail(port.Errors, where, "GET_NODE_CONNECTION_INFORMATION_EX", Code(connection));
                        byte[] v2 = Request(16, number); Put(v2, 4, 16); Put(v2, 8, 4);
                        Reply protocols = Call(file, 279, v2, 16);
                        if (protocols.Error == 0 && protocols.Bytes >= 16) {
                            uint bits = U32(protocols.Data, 8), flags = U32(protocols.Data, 12);
                            port.Protocols = new Protocols {
                                RawProtocols = bits, RawFlags = flags, Usb110 = (bits & 1) != 0, Usb200 = (bits & 2) != 0, Usb300 = (bits & 4) != 0,
                                OperatingSuperSpeed = (flags & 1) != 0, CapableSuperSpeed = (flags & 2) != 0,
                                OperatingSuperSpeedPlus = (flags & 4) != 0, CapableSuperSpeedPlus = (flags & 8) != 0
                            };
                            if (port.ConnectionStatus == 1 && (flags & 4) != 0) port.Speed = "SuperSpeedPlus";
                        } else Fail(port.Errors, where, "GET_NODE_CONNECTION_INFORMATION_EX_V2", Code(protocols));
                        for (int companion = 0; companion <= UInt16.MaxValue; companion++) {
                            byte[] request = Request(18, number); Array.Copy(BitConverter.GetBytes((ushort)companion), 0, request, 12, 2);
                            Reply reply = Variable(file, 278, request, 4);
                            if (reply.Error != 0 || reply.Bytes < 18) {
                                if (companion == 0) Fail(port.Errors, where, "GET_PORT_CONNECTOR_PROPERTIES", Code(reply));
                                break;
                            }
                            uint flags = U32(reply.Data, 8); string link = Name(reply, 16);
                            port.Connectors.Add(new Connector {
                                CompanionIndex = U16(reply.Data, 12), CompanionPortNumber = U16(reply.Data, 14),
                                CompanionHub = link.Length == 0 ? null : HubId(link), CompanionHubSymbolicLinkName = PublicLink(link), RawProperties = flags,
                                UserConnectable = (flags & 1) != 0, DebugCapable = (flags & 2) != 0, MultipleCompanions = (flags & 4) != 0, TypeC = (flags & 8) != 0
                            });
                            if ((flags & 4) == 0) break;
                        }
                        if (port.ConnectionStatus != 1) continue;
                        Reply driver = Variable(file, 264, Request(10, number), 4);
                        if (driver.Error == 0) port.DriverKey = Name(driver, 8);
                        else Fail(port.Errors, where, "GET_NODE_CONNECTION_DRIVERKEY_NAME", driver.Error);
                        if (port.DeviceIsHub != true) continue;
                        Reply child = Variable(file, 261, Request(10, number), 4);
                        string childLink = child.Error == 0 ? Name(child, 8) : "";
                        if (childLink.Length == 0) { Fail(port.Errors, where, "GET_NODE_CONNECTION_NAME", Code(child)); continue; }
                        port.ChildHub = HubId(childLink);
                        Enqueue(queue, queued, childLink, item.Controller, item.Id, number, false);
                    }
                }
            }
            return snapshot;
        }
    }
}
'@
$commands.Add('Add-Type C#: SetupDi/CM device interfaces, read-only registry, GET-only USB hub IOCTLs, EnumSystemFirmwareTables/GetSystemFirmwareTable(ACPI), SetupGetInfDriverStoreLocation')
[IO.File]::Copy($PSCommandPath, (OutPath 'collector.ps1'))

# CM_RESOURCE_LIST with ARM64 (pack 4, 20-byte) partial descriptors.
function DecodeResources([byte[]]$Data, [uint32]$RegistryType) {
    if ($RegistryType -eq 9) {
        $full = New-Object byte[] ($Data.Length + 4)
        [Array]::Copy([BitConverter]::GetBytes([uint32]1), $full, 4)
        [Array]::Copy($Data, 0, $full, 4, $Data.Length)
        $Data = $full
    } elseif ($RegistryType -ne 8) { throw 'Not a resource list.' }
    if ($Data.Length -lt 4) { throw 'Truncated CM_RESOURCE_LIST.' }
    $fullCount = [BitConverter]::ToUInt32($Data, 0)
    $cursor = [long]4
    for ($full = 0; $full -lt $fullCount; $full++) {
        if ($cursor + 16 -gt $Data.Length) { throw 'Truncated full descriptor.' }
        $bus = [BitConverter]::ToUInt32($Data, [int]($cursor + 4))
        $count = [BitConverter]::ToUInt32($Data, [int]($cursor + 12))
        $cursor += 16
        if ($cursor + [long]$count * 20 -gt $Data.Length) { throw 'Truncated partial descriptors.' }
        $extra = [long]0
        for ($i = 0; $i -lt $count; $i++) {
            $type = $Data[$cursor]
            $flags = [BitConverter]::ToUInt16($Data, [int]($cursor + 2))
            $row = [ordered]@{ Type = [int]$type; Flags = $flags; Bus = $bus }
            if (@(1, 3, 7) -contains $type) {
                $start = [BitConverter]::ToUInt64($Data, [int]($cursor + 4))
                $scale = [decimal]1
                if ($type -eq 7) {
                    switch ($flags -band 0x0e00) {
                        0x0200 { $scale = [decimal]256 }
                        0x0400 { $scale = [decimal]65536 }
                        0x0800 { $scale = [decimal]4294967296 }
                        default { throw 'Unknown MemoryLarge encoding.' }
                    }
                }
                $length = [decimal][BitConverter]::ToUInt32($Data, [int]($cursor + 12)) * $scale
                $row.Start = Hex $start
                $row.Length = Hex $length
                $row.EndInclusive = $(if ($length) { Hex ([decimal]$start + $length - 1) } else { $null })
            } elseif ($type -eq 2) {
                $row.Level = [BitConverter]::ToUInt16($Data, [int]($cursor + 4))
                $row.Group = [BitConverter]::ToUInt16($Data, [int]($cursor + 6))
                $row.Vector = [BitConverter]::ToUInt32($Data, [int]($cursor + 8))
                $row.Affinity = Hex ([BitConverter]::ToUInt64($Data, [int]($cursor + 12)))
            } elseif ($type -eq 5) {
                if ($i -ne $count - 1) { throw 'Device-specific data is not last.' }
                $extra = [BitConverter]::ToUInt32($Data, [int]($cursor + 4))
                $row.DeviceSpecificBytes = $extra
            }
            [pscustomobject]$row
            $cursor += 20
        }
        $cursor += $extra
        if ($cursor -gt $Data.Length) { throw 'Truncated device-specific data.' }
    }
}

function ReadPnp {
    $commands.Add('Get-PnpDevice -PresentOnly; Get-PnpDeviceProperty')
    $keys = @('Parent', 'HardwareIds', 'CompatibleIds', 'Service', 'DriverInfPath', 'DriverVersion', 'BiosDeviceName', 'LocationPaths', 'Driver') |
        ForEach-Object { 'DEVPKEY_Device_' + $_ }
    $map = @{}
    foreach ($device in @(Get-PnpDevice -PresentOnly)) {
        # Peripheral endpoints can carry personal names, addresses and volume labels.
        if ($device.InstanceId -match '^(BTHENUM|BTHLE|BTHLEDEVICE|BTHHFENUM|BTHMODEM)\\|^SWD\\(MMDEVAPI|PRINTENUM|WPDBUSENUM|DAF[^\\]*)\\') { continue }
        $p = @{}
        foreach ($v in @(Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName $keys -ErrorAction SilentlyContinue)) { $p[$v.KeyName.Substring(15)] = $v.Data }
        $pld = Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName '{540B947E-8B40-45BC-A8A2-6A0B894CBDA2} 9' -ErrorAction SilentlyContinue
        $location = $null
        if ($pld) { $location = $pld.Data }
        if ($location -is [byte[]]) { $location = [BitConverter]::ToString($location).Replace('-', '') }
        $map[$device.InstanceId] = @{
            Parent = $p['Parent']; Driver = $p['Driver']
            Row = [pscustomobject]@{
                Device = Token $device.InstanceId; Parent = Token $p['Parent']; Enumerator = ($device.InstanceId -split '\\', 2)[0]
                Class = $device.Class; Name = Redact $device.FriendlyName; Status = [string]$device.Status
                HardwareIds = @($p['HardwareIds'] | Where-Object { $null -ne $_ }); CompatibleIds = @($p['CompatibleIds'] | Where-Object { $null -ne $_ }); Service = $p['Service']
                Inf = $p['DriverInfPath']; DriverVersion = $p['DriverVersion']; BiosDeviceName = $p['BiosDeviceName']
                LocationPaths = @($p['LocationPaths'] | Where-Object { $null -ne $_ }); PhysicalDeviceLocation = $location
            }
        }
    }
    $map
}

function ReadResources {
    $commands.Add('Get-CimInstance Win32_PnPAllocatedResource, Win32_DeviceMemoryAddress; Enum\<device>\LogConf raw values')
    $ends = @{}
    foreach ($m in @(Cim Win32_DeviceMemoryAddress @('StartingAddress', 'EndingAddress'))) { $ends[[string]$m.StartingAddress] = $m.EndingAddress }
    $result = @{}
    foreach ($id in $pnp.Keys) { $result[$id] = [pscustomobject]@{ Device = Token $id; Wmi = @(); LogConf = @() } }
    foreach ($a in @(Cim Win32_PnPAllocatedResource @('Dependent', 'Antecedent'))) {
        if (-not $a.Dependent -or -not $a.Antecedent) { AddIssue 'pnp-resources' 'association-endpoint-unavailable'; continue }
        $id = $a.Dependent.DeviceID
        if (-not $id -or -not $result.ContainsKey($id)) { continue }
        $r = $a.Antecedent
        $class = $r.CimSystemProperties.ClassName
        $row = [ordered]@{ Class = $class -replace '^Win32_' }
        switch ($class) {
            'Win32_DeviceMemoryAddress' { $row.Start = Hex $r.StartingAddress; $row.End = Hex $ends[[string]$r.StartingAddress] }
            'Win32_PortResource' { $row.Start = Hex $r.StartingAddress }
            'Win32_IRQResource' { $row.Irq = $r.IRQNumber }
            'Win32_DMAChannel' { $row.Channel = $r.DMAChannel }
        }
        $result[$id].Wmi += [pscustomobject]$row
    }
    foreach ($id in $pnp.Keys) {
        $token = Token $id
        foreach ($value in @('BootConfig', 'AllocConfig', 'BasicConfigVector', 'FilteredConfigVector')) {
            try { $blob = [YogaInventory.Native]::RegistryBytes("SYSTEM\CurrentControlSet\Enum\$id\LogConf", $value) }
            catch { AddIssue $token "logconf-$value-unreadable" $_; continue }
            if (-not $blob) { continue }
            $file = "pnp/logconf/$token-$value.bin"
            WriteBytes $file $blob.Data
            $decoded = $null
            if (@(8, 9) -contains $blob.Type) {
                try { $decoded = @(DecodeResources $blob.Data $blob.Type) } catch { AddIssue $token "logconf-$value-undecoded" $_ }
            }
            $result[$id].LogConf += [pscustomobject]@{ Value = $value; RegistryType = $blob.Type; File = $file; Decoded = $decoded }
        }
    }
    $result
}

function Ancestors([string]$Id) {
    $visited = @{}
    while ($Id -and $pnp.ContainsKey($Id) -and -not $visited.ContainsKey($Id)) {
        $visited[$Id] = $true
        $Id
        $Id = $pnp[$Id].Parent
    }
}
function CoversRightMmio($Resource) {
    $ranges = @($Resource.Wmi | Where-Object { $_.Class -eq 'DeviceMemoryAddress' -and $_.End } | ForEach-Object { , @($_.Start, $_.End) })
    foreach ($l in $Resource.LogConf) { $ranges += @($l.Decoded | Where-Object { $_ -and @(3, 7) -contains $_.Type -and $_.EndInclusive } | ForEach-Object { , @($_.Start, $_.EndInclusive) }) }
    foreach ($range in $ranges) {
        if ([Convert]::ToUInt64($range[0].Substring(2), 16) -le $rightMmio -and $rightMmio -le [Convert]::ToUInt64($range[1].Substring(2), 16)) { return $true }
    }
    $false
}
function PnpRow([string]$Id) { if ($Id -and $pnp.ContainsKey($Id)) { $pnp[$Id].Row } }

function UsbSnapshot([string]$Name) {
    $raw = [YogaInventory.Native]::Usb()
    $controllerOf = @{}
    $controllers = @(foreach ($c in $raw.Controllers) {
        if ($c.PnpId) { $controllerOf[$c.PnpId] = $c.Id }
        $owner = @(Ancestors $c.PnpId | Where-Object { $resources.ContainsKey($_) -and (CoversRightMmio $resources[$_]) } | Select-Object -First 1)
        [pscustomobject]@{
            Id = $c.Id; RootHub = $c.RootHub; Pnp = PnpRow $c.PnpId; Resources = $(if ($c.PnpId -and $resources.ContainsKey($c.PnpId)) { $resources[$c.PnpId] })
            CoversMmio0x0A000000 = [bool]$owner.Count; MmioOwner = $(if ($owner.Count) { Token $owner[0] })
        }
    })
    $hubs = @(foreach ($h in $raw.Hubs) {
        $controller = $h.Controller
        if (-not $controller) { $controller = @(Ancestors $h.PnpId | Where-Object { $controllerOf.ContainsKey($_) } | ForEach-Object { $controllerOf[$_] } | Select-Object -First 1)[0] }
        [pscustomobject]@{
            Id = $h.Id; Controller = $controller; ParentHub = $h.ParentHub; ParentPort = $h.ParentPort; IsRoot = $h.IsRoot; PortCount = $h.PortCount
            HubType = $h.HubType; CapabilityFlags = $h.CapabilityFlags; BusPowered = $h.BusPowered; SymbolicLink = $h.SymbolicLink; Pnp = PnpRow $h.PnpId
        }
    })
    $byDriver = @{}
    foreach ($id in $pnp.Keys) { if ($pnp[$id].Driver) { $byDriver[$pnp[$id].Driver] = Token $id } }
    $ports = @(foreach ($p in $raw.Ports) {
        $p | Select-Object Hub, Number, ConnectionStatus, Speed, RawSpeed, DeviceIsHub, Device, Protocols, Connectors, ChildHub, DriverKey, Errors,
            @{ Name = 'DeviceToken'; Expression = { if ($_.DriverKey -and $byDriver.ContainsKey($_.DriverKey)) { $byDriver[$_.DriverKey] } } }
    })
    $routers = @(foreach ($id in $pnp.Keys) {
        $row = $pnp[$id].Row
        if ($row.Enumerator -eq 'USB4' -or $row.Service -match '(?i)usb4') { [pscustomobject]@{ Pnp = $row; Resources = $resources[$id] } }
    })
    $snapshot = [pscustomobject]@{
        Name = $Name; TimeUtc = [DateTime]::UtcNow.ToString('o'); Controllers = $controllers; Hubs = $hubs; Ports = $ports
        Usb4Routers = $routers; Errors = @($raw.Errors)
    }
    WriteJson "usb/$Name.json" $snapshot
    if ($raw.Errors.Count -or @($raw.Ports | Where-Object { $_.Errors.Count }).Count) { AddIssue "usb-$Name" 'some-hub-queries-failed; see-Errors-fields' }
    $snapshot
}
function Route($Snapshot, $Port) {
    $hub = @($Snapshot.Hubs | Where-Object { $_.Id -eq $Port.Hub })[0]
    $number = $Port.Number
    $path = @()
    $visited = @{}
    while ($hub -and -not $visited.ContainsKey($hub.Id)) {
        $visited[$hub.Id] = $true
        $path += [pscustomobject]@{ Hub = $hub.Id; Port = $number }
        if ($hub.IsRoot) {
            $controller = @($Snapshot.Controllers | Where-Object { $_.Id -eq $hub.Controller })[0]
            return [pscustomobject]@{
                Controller = $hub.Controller; RootHub = $hub.Id; RootPort = $number; Path = $path; Complete = $true
                CoversMmio0x0A000000 = $(if ($controller) { $controller.CoversMmio0x0A000000 }); BiosDeviceName = $(if ($controller -and $controller.Pnp) { $controller.Pnp.BiosDeviceName })
            }
        }
        $number = $hub.ParentPort
        $hub = @($Snapshot.Hubs | Where-Object { $_.Id -eq $hub.ParentHub })[0]
    }
    [pscustomobject]@{ Controller = $null; RootHub = $null; RootPort = $null; Path = $path; Complete = $false }
}
function PortState($Port) {
    if ($Port.Device) { '{0}/{1:X4}:{2:X4}/{3}' -f $Port.ConnectionStatus, $Port.Device.VID, $Port.Device.PID, $Port.Speed } else { [string]$Port.ConnectionStatus }
}

Step 'platform' {
    ExportCim 'platform/computer.json' Win32_ComputerSystem @('Manufacturer', 'Model', 'SystemFamily', 'SystemSKUNumber', 'SystemType', 'TotalPhysicalMemory', 'NumberOfLogicalProcessors')
    $biosKey = Get-Item -LiteralPath 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS'
    try {
        WriteJson 'platform/product.json' ([ordered]@{
            Vendor = $biosKey.GetValue('SystemManufacturer', $null)
            Name = $biosKey.GetValue('SystemProductName', $null)
            Version = $biosKey.GetValue('SystemVersion', $null)
        })
    } finally { $biosKey.Close() }
    ExportCim 'platform/baseboard.json' Win32_BaseBoard @('Manufacturer', 'Product', 'Version')
    ExportCim 'platform/bios.json' Win32_BIOS @('Manufacturer', 'SMBIOSBIOSVersion', 'ReleaseDate', 'SystemBiosMajorVersion', 'SystemBiosMinorVersion', 'EmbeddedControllerMajorVersion', 'EmbeddedControllerMinorVersion')
    ExportCim 'platform/cpu.json' Win32_Processor @('Name', 'Manufacturer', 'Architecture', 'NumberOfCores', 'NumberOfLogicalProcessors', 'MaxClockSpeed')
    ExportCim 'platform/ram.json' Win32_PhysicalMemory @('Capacity', 'Speed', 'ConfiguredClockSpeed', 'SMBIOSMemoryType', 'Manufacturer', 'PartNumber', 'DeviceLocator')
    $key = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [ordered]@{}
    foreach ($name in @('ProductName', 'DisplayVersion', 'EditionID', 'CurrentBuildNumber', 'UBR', 'BuildLabEx')) { $build[$name] = $key.GetValue($name, $null) }
    WriteJson 'platform/windows.json' $build
}
Step 'security' {
    $secureBoot = $null
    try { $secureBoot = [bool](Confirm-SecureBootUEFI) } catch { AddIssue 'secure-boot' 'unavailable' $_ }
    WriteJson 'platform/secure-boot.json' @{ Enabled = $secureBoot }
    $commands.Add('Get-CimInstance Win32_EncryptableVolume; Invoke-CimMethod GetEncryptionMethod/GetConversionStatus')
    $volumes = @()
    try { $volumes = @(Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume) }
    catch { AddIssue 'bitlocker' 'provider-unavailable' $_ }
    if (-not $volumes.Count) { AddIssue 'bitlocker' 'no-data' }
    WriteJson 'platform/bitlocker.json' @(foreach ($volume in $volumes) {
        $encryption = $null
        $conversion = $null
        try {
            $reply = Invoke-CimMethod -InputObject $volume -MethodName GetEncryptionMethod
            if ($reply.ReturnValue -eq 0) { $encryption = $reply.EncryptionMethod }
            else { AddIssue 'bitlocker' "GetEncryptionMethod-return-$($reply.ReturnValue)" }
        } catch { AddIssue 'bitlocker' 'GetEncryptionMethod-unavailable' $_ }
        try {
            $reply = Invoke-CimMethod -InputObject $volume -MethodName GetConversionStatus
            if ($reply.ReturnValue -eq 0) { $conversion = $reply.ConversionStatus }
            else { AddIssue 'bitlocker' "GetConversionStatus-return-$($reply.ReturnValue)" }
        } catch { AddIssue 'bitlocker' 'GetConversionStatus-unavailable' $_ }
        [pscustomobject]@{
            DriveLetter = $volume.DriveLetter; ProtectionStatus = $volume.ProtectionStatus
            EncryptionMethod = $encryption; ConversionStatus = $conversion
        }
    })
    ExportCim 'platform/tpm.json' Win32_Tpm @('IsActivated_InitialValue', 'IsEnabled_InitialValue', 'SpecVersion', 'ManufacturerIdTxt', 'ManufacturerVersion') 'root\cimv2\Security\MicrosoftTpm'
    ExportCim 'platform/device-guard.json' Win32_DeviceGuard @('VirtualizationBasedSecurityStatus', 'SecurityServicesConfigured', 'SecurityServicesRunning', 'CodeIntegrityPolicyEnforcementStatus') 'root\Microsoft\Windows\DeviceGuard'
}
$disks = @()
Step 'storage' {
    $script:disks = @(Cim Win32_DiskDrive @('Index', 'Model', 'Size', 'FirmwareRevision', 'InterfaceType', 'BytesPerSector', 'PNPDeviceID'))
    WriteJson 'storage/disks.json' @($disks | Select-Object Index, Model, Size, FirmwareRevision, InterfaceType, BytesPerSector, @{ Name = 'Device'; Expression = { Token $_.PNPDeviceID } })
    WriteJson 'storage/geometry.json' @(Get-Disk | Select-Object Number, BusType, Size, LogicalSectorSize, PhysicalSectorSize, PartitionStyle, IsBoot, IsSystem)
    $types = @{
        'c12a7328-f81f-11d2-ba4b-00a0c93ec93b' = 'EFI System'; 'e3c9e316-0b5c-4db8-817d-f92df00215ae' = 'Microsoft Reserved'
        'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7' = 'Microsoft Basic Data'; 'de94bba4-06d1-4d40-a16a-bfd50179d6ac' = 'Windows Recovery'
    }
    WriteJson 'storage/internal-partitions.json' @(foreach ($p in @(Get-Partition -DiskNumber $systemDisk.Number)) {
        $kind = $types[([string]$p.GptType).Trim('{}').ToLowerInvariant()]
        $fs = @($p | Get-Volume -ErrorAction SilentlyContinue | ForEach-Object FileSystemType)
        [pscustomobject]@{ Number = $p.PartitionNumber; Offset = $p.Offset; Size = $p.Size; Type = $(if ($kind) { $kind } else { 'Other' }); FileSystem = $fs; IsBoot = $p.IsBoot; IsSystem = $p.IsSystem }
    })
}

$pnp = @{}
$resources = @{}
Step 'pnp' {
    $script:pnp = ReadPnp
    WriteJson 'pnp/devices.json' @($pnp.Values | ForEach-Object { $_.Row })
    $script:resources = ReadResources
    WriteJson 'pnp/resources.json' @($resources.Values)
}

Step 'usb' {
    $commands.Add('USB hub IOCTLs (GET only): 258 NODE_INFORMATION/ROOT_HUB_NAME, 261 CONNECTION_NAME, 264 DRIVERKEY_NAME, 274 CONNECTION_INFORMATION_EX, 276 HUB_CAPABILITIES_EX, 277 HUB_INFORMATION_EX, 278 PORT_CONNECTOR_PROPERTIES, 279 CONNECTION_INFORMATION_EX_V2')
    $initial = UsbSnapshot 'initial'
    $outputIds = @($disks | Where-Object { $_.Index -eq $targetDisk.Number } | ForEach-Object { Ancestors $_.PNPDeviceID })
    $outputDrivers = @($outputIds | ForEach-Object { $pnp[$_].Driver } | Where-Object { $_ })
    $outputRoutes = @($initial.Ports | Where-Object { $_.DriverKey -and $outputDrivers -contains $_.DriverKey } | ForEach-Object { Route $initial $_ })
    $resolved = @($outputRoutes | Where-Object { $_.Complete }).Count -gt 0
    $map = @([pscustomobject]@{ PhysicalPort = $OutputPort; Evidence = 'output-disk'; Routes = $outputRoutes })
    if ($OutputPort -eq 'Unknown' -or -not $resolved) { AddIssue 'usb-output-port' 'physical-label-or-route-unresolved' }
    if ($MapUsbPorts) {
        foreach ($physical in @('LeftRear', 'LeftFront', 'Right')) {
            if ($physical -eq $OutputPort -and $resolved) { continue }
            [void](Read-Host "Keep the output drive connected and unplug the probe device, then press Enter")
            Start-Sleep -Seconds 2
            $before = UsbSnapshot "$physical-before"
            if ((Read-Host "Plug the probe into the $physical port, wait 5 seconds, then press Enter (S to skip)") -eq 'S') { AddIssue "map-$physical" 'skipped'; continue }
            Start-Sleep -Seconds 3
            $after = UsbSnapshot "$physical-after"
            $was = @{}
            foreach ($p in $before.Ports) { $was["$($p.Hub):$($p.Number)"] = PortState $p }
            $changes = @(foreach ($p in $after.Ports) {
                $old = $was["$($p.Hub):$($p.Number)"]
                $now = PortState $p
                if ($now -ne $old) { [pscustomobject]@{ Hub = $p.Hub; Port = $p.Number; Before = $old; After = $now; Route = Route $after $p } }
            })
            if (-not $changes.Count) { AddIssue "map-$physical" 'no-port-change-observed' }
            $map += [pscustomobject]@{ PhysicalPort = $physical; Evidence = 'probe'; Before = "usb/$physical-before.json"; After = "usb/$physical-after.json"; Changes = $changes }
        }
    }
    WriteJson 'usb/physical-map.json' $map
}

Step 'acpi' {
    $commands.Add('ACPI: HKLM\HARDWARE\ACPI binaries, EnumSystemFirmwareTables/GetSystemFirmwareTable; MSDM and SLIC skipped')
    $records = New-Object 'Collections.Generic.List[object]'
    function StoreTable([byte[]]$Data, [string]$Source) {
        if (-not $Data -or $Data.Length -lt 36) { return }
        $sig = [Text.Encoding]::ASCII.GetString($Data, 0, 4)
        $length = [BitConverter]::ToUInt32($Data, 4)
        if ($excluded -contains $sig -or $sig -notmatch '^[\x21-\x7e]{4}$' -or $length -lt 36 -or $length -gt $Data.Length) { return }
        $table = New-Object byte[] $length
        [Array]::Copy($Data, $table, [int]$length)
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $digest = [BitConverter]::ToString($sha.ComputeHash($table)).Replace('-', '') } finally { $sha.Dispose() }
        if (@($records | Where-Object { $_.Signature -ceq $sig -and $_.SHA256 -eq $digest }).Count) { return }
        $instance = @($records | Where-Object { $_.Signature -ceq $sig }).Count
        $file = 'acpi/{0}-{1}.aml' -f ($sig -replace '[^A-Za-z0-9_]', '_'), $instance
        WriteBytes $file $table
        $facs = $sig -ceq 'FACS'
        $records.Add([pscustomobject]@{
            Signature = $sig; Instance = $instance; Length = $length; SHA256 = $digest; File = $file; Source = $Source
            Revision = $(if ($facs) { $table[32] } else { $table[8] })
            OemId = $(if (-not $facs) { [Text.Encoding]::ASCII.GetString($table, 10, 6).TrimEnd([char]0, ' ') })
            OemTableId = $(if (-not $facs) { [Text.Encoding]::ASCII.GetString($table, 16, 8).TrimEnd([char]0, ' ') })
            OemRevision = $(if (-not $facs) { [BitConverter]::ToUInt32($table, 24) })
        })
    }
    try {
        foreach ($root in @(Get-ChildItem -LiteralPath 'HKLM:\HARDWARE\ACPI')) {
            if ($excluded -contains $root.PSChildName) { continue }
            foreach ($key in @($root) + @(Get-ChildItem -LiteralPath $root.PSPath -Recurse)) {
                foreach ($name in $key.GetValueNames()) {
                    if ($key.GetValueKind($name) -eq [Microsoft.Win32.RegistryValueKind]::Binary) { StoreTable $key.GetValue($name) "registry:$($key.Name -replace '^HKEY_LOCAL_MACHINE\\')" }
                }
            }
        }
    } catch { AddIssue 'acpi-registry' 'incomplete' $_ }
    if ($AcpiDump) {
        try {
            $dumpDir = Split-Path -Parent (OutPath 'acpi/acpidump/x')
            $tool = Get-Item -LiteralPath $AcpiDump
            $commands.Add("acpidump -b -n SSDT ($($tool.VersionInfo.FileVersion), SHA256 $((Get-FileHash -LiteralPath $tool.FullName -Algorithm SHA256).Hash))")
            $process = Start-Process -FilePath $tool.FullName -ArgumentList '-b', '-n', 'SSDT' -WorkingDirectory $dumpDir -Wait -NoNewWindow -PassThru
            if ($process.ExitCode) { AddIssue 'acpidump' "exit-$($process.ExitCode)" }
            foreach ($f in @(Get-ChildItem -LiteralPath $dumpDir -Filter '*.dat')) { StoreTable ([IO.File]::ReadAllBytes($f.FullName)) "acpidump:$($f.Name)" }
        } catch { AddIssue 'acpidump' 'unavailable' $_ }
    }
    $listed = @{}
    try { foreach ($sig in [YogaInventory.Native]::AcpiSignatures()) { $listed[$sig] = 1 + [int]$listed[$sig] } }
    catch { AddIssue 'acpi-enumeration' 'unavailable' $_ }
    foreach ($sig in @($listed.Keys)) {
        if ($excluded -contains $sig) { continue }
        try { StoreTable ([YogaInventory.Native]::Acpi($sig)) 'GetSystemFirmwareTable' } catch { AddIssue "acpi-$sig" 'unreadable' $_ }
    }
    $coverage = @(foreach ($sig in @(@($listed.Keys) + @($records | ForEach-Object Signature) | Sort-Object -Unique)) {
        $stored = @($records | Where-Object { $_.Signature -ceq $sig }).Count
        $missing = $(if ($excluded -contains $sig -or -not $listed.ContainsKey($sig)) { 0 } else { [Math]::Max(0, $listed[$sig] - $stored) })
        if ($missing) { AddIssue "acpi-$sig" "$missing-listed-instance(s)-not-retrievable-from-Windows" }
        [pscustomobject]@{ Signature = $sig; Excluded = $excluded -contains $sig; Listed = $listed[$sig]; Stored = $stored; Missing = $missing }
    })
    WriteJson 'acpi/index.json' @($records)
    WriteJson 'acpi/coverage.json' $coverage
}

Step 'memory-map' {
    $commands.Add('HKLM\HARDWARE\RESOURCEMAP\System Resources\Physical Memory .Raw/.Translated')
    foreach ($name in @('.Raw', '.Translated')) {
        $blob = [YogaInventory.Native]::RegistryBytes('HARDWARE\RESOURCEMAP\System Resources\Physical Memory', $name)
        if (-not $blob) { AddIssue 'memory-map' "missing-$name"; continue }
        WriteBytes "memory/physical-memory$name.bin" $blob.Data
        try { WriteJson "memory/physical-memory$name.json" @(DecodeResources $blob.Data $blob.Type) } catch { AddIssue 'memory-map' "undecoded-$name" $_ }
    }
}

# Clears the EDID serial fields and DisplayID identity/vendor blocks, then fixes the checksums.
function SanitizeEdid([byte[]]$Edid) {
    $blocks = New-Object 'Collections.Generic.List[byte[]]'
    for ($offset = 0; $offset + 128 -le $Edid.Length; $offset += 128) {
        $b = New-Object byte[] 128
        [Array]::Copy($Edid, $offset, $b, 0, 128)
        if ($offset -eq 0) { for ($j = 12; $j -le 15; $j++) { $b[$j] = 0 }; $dtd = 54 }
        elseif ($b[0] -eq 2) { $dtd = [int]$b[2]; if ($dtd -lt 4 -or $dtd -gt 126) { $dtd = 127 } }
        elseif ($b[0] -eq 0x70) {
            $end = 5 + [int]$b[2]
            if ($end -gt 126) { AddIssue 'edid' 'invalid-DisplayID-length'; continue }
            for ($j = 5; $j + 3 -le $end; $j += 3 + $n) {
                $n = [int]$b[$j + 2]
                if ($j + 3 + $n -gt $end) { throw 'Invalid DisplayID data block.' }
                if (@(0, 0x20, 0x7e, 0x7f) -contains $b[$j]) { for ($k = 0; $k -lt $n; $k++) { $b[$j + 3 + $k] = 0 } }
            }
            $sum = 0
            for ($j = 1; $j -lt $end; $j++) { $sum += $b[$j] }
            $b[$end] = [byte]((256 - $sum % 256) % 256)
            $dtd = 127
        } else { AddIssue 'edid' "extension-0x$('{0:X2}' -f $b[0])-omitted"; continue }
        for ($j = $dtd; $j + 18 -le 127; $j += 18) {
            if ($b[$j] -eq 0 -and $b[$j + 1] -eq 0 -and $b[$j + 3] -eq 0xff) { for ($k = 5; $k -lt 18; $k++) { $b[$j + $k] = 0x20 } }
        }
        $blocks.Add($b)
    }
    if (-not $blocks.Count) { return $null }
    $blocks[0][126] = [byte]($blocks.Count - 1)
    $clean = New-Object byte[] (128 * $blocks.Count)
    for ($j = 0; $j -lt $blocks.Count; $j++) {
        $sum = 0
        for ($k = 0; $k -lt 127; $k++) { $sum += $blocks[$j][$k] }
        $blocks[$j][127] = [byte]((256 - $sum % 256) % 256)
        [Array]::Copy($blocks[$j], 0, $clean, 128 * $j, 128)
    }
    , $clean
}

Step 'input-display-power' {
    $commands.Add('Enum\<device>\Device Parameters HID descriptors and EDID')
    foreach ($id in $pnp.Keys) {
        $path = "HKLM:\SYSTEM\CurrentControlSet\Enum\$id\Device Parameters"
        $token = Token $id
        $key = $null
        try {
            if (-not (Test-Path -LiteralPath $path)) { continue }
            $key = Get-Item -LiteralPath $path
            foreach ($name in @('HidDescriptor', 'ReportDescriptor', 'HIDReportDescriptor', 'HidDescriptorAddress')) {
                $v = $key.GetValue($name, $null)
                if ($v -is [byte[]]) { WriteBytes "input/$token-$name.bin" $v }
                elseif ($null -ne $v) { WriteJson "input/$token-$name.json" @{ Value = $v } }
            }
            $edid = $key.GetValue('EDID', $null)
            if ($id -like 'DISPLAY\*' -and $edid -is [byte[]] -and $edid.Length -ge 128) {
                try { $clean = SanitizeEdid $edid; if ($clean) { WriteBytes "display/$token-edid.bin" $clean } } catch { AddIssue 'edid' 'unsanitized-omitted' $_ }
            }
        } catch { AddIssue $token 'device-parameters-incomplete' $_ }
        finally { if ($key) { $key.Close() } }
    }
    ExportCim 'display/controller.json' Win32_VideoController @('Name', 'DriverVersion', 'CurrentHorizontalResolution', 'CurrentVerticalResolution', 'CurrentRefreshRate', 'CurrentBitsPerPixel')
    WriteJson 'display/source-modes.json' @(Cim WmiMonitorListedSupportedSourceModes @('Active', 'PreferredMonitorSourceModeIndex', 'MonitorSourceModes') 'root\wmi' | ForEach-Object {
        [pscustomobject]@{
            Active = $_.Active; Preferred = $_.PreferredMonitorSourceModeIndex
            Modes = @($_.MonitorSourceModes | Select-Object HorizontalActivePixels, VerticalActivePixels, PixelClockRate, VerticalRefreshRateNumerator, VerticalRefreshRateDenominator,
                HorizontalBlankingPixels, VerticalBlankingPixels, HorizontalSyncOffset, VerticalSyncOffset, HorizontalSyncPulseWidth, VerticalSyncPulseWidth,
                HorizontalPolarityType, VerticalPolarityType, IsInterlaced)
        }
    })
    ExportCim 'power/battery-design.json' BatteryStaticData @('DesignedCapacity', 'Technology', 'Chemistry') 'root\wmi'
    ExportCim 'power/battery-full.json' BatteryFullChargedCapacity @('FullChargedCapacity') 'root\wmi'
    ExportCim 'power/battery-cycles.json' BatteryCycleCount @('CycleCount') 'root\wmi'
    ExportCim 'power/battery-status.json' BatteryStatus @('PowerOnline', 'Discharging', 'Charging', 'Critical', 'Voltage', 'ChargeRate', 'DischargeRate', 'RemainingCapacity') 'root\wmi'
    ExportCim 'power/thermal.json' MSAcpi_ThermalZoneTemperature @('InstanceName', 'CurrentTemperature', 'CriticalTripPoint', 'PassiveTripPoint') 'root\wmi'
    ExportCim 'power/fans.json' Win32_Fan @('DesiredSpeed', 'VariableSpeed', 'Status')
}

$toolVersions = @{}
function Tool([string]$Exe, [string[]]$Arguments, [string]$Name) {
    $path = Join-Path $env:SystemRoot "System32\$Exe"
    $toolVersions[$Exe] = (Get-Item -LiteralPath $path).VersionInfo.FileVersion
    $commands.Add("$Exe $($Arguments -join ' ')")
    $ErrorActionPreference = 'Continue'
    $text = @(& $path @Arguments 2>&1 | ForEach-Object { [string]$_ }) -join [Environment]::NewLine
    [IO.File]::WriteAllText((OutPath $Name), (Redact $text), $utf8)
    $LASTEXITCODE
}
Step 'tools' {
    if (Tool 'pnputil.exe' @('/enum-drivers', '/files') 'drivers/pnputil.txt') { [void](Tool 'pnputil.exe' @('/enum-drivers') 'drivers/pnputil.txt') }
    [void](Tool 'powercfg.exe' @('/a') 'power/sleep-states.txt')
}

$estimated = [long]0
Step 'driver-store' {
    $commands.Add('DriverStore\FileRepository: bound, platform-vendor and firmware-bearing packages copied whole')
    $bindings = @(Cim Win32_PnPSignedDriver @('DeviceID', 'InfName', 'DriverVersion', 'DriverDate', 'DriverProviderName') | Where-Object { $_.DeviceID -and $pnp.ContainsKey($_.DeviceID) })
    WriteJson 'drivers/bindings.json' @($bindings | Select-Object @{ Name = 'Device'; Expression = { Token $_.DeviceID } }, InfName, DriverVersion, DriverDate, DriverProviderName)
    $bound = @{}
    $infMap = @(foreach ($inf in @($bindings | ForEach-Object InfName | Where-Object { $_ } | Sort-Object -Unique)) {
        try {
            $package = Split-Path -Leaf (Split-Path -Parent ([YogaInventory.Native]::OriginalInf((Join-Path $env:SystemRoot "INF\$inf"))))
            $bound[$package] = $true
            [pscustomobject]@{ Published = $inf; Package = $package }
        } catch { AddIssue 'driver-store' "inf-unmapped-$inf" $_ }
    })
    WriteJson 'drivers/inf-map.json' $infMap
    $store = Join-Path $env:SystemRoot 'System32\DriverStore\FileRepository'
    $firmwareName = '(?i)^(qcadsp|qccdsp|qcdxkmsuc|qcvss|adsp_|cdsp_|fastrpc_|gen70500|hmtbtfw|hmtnv|amss\.|m3\.|board-2\.|regdb\.)|\.(mbn|mdt|b[0-9a-f]{2}|tlv|jsn)$'
    $vendor = '(?i)Qualcomm|Snapdragon|QCOM|QCA|Lenovo|83ED|Parade|PS8830|WCN|Hexagon'
    $selected = @()
    $selection = @(foreach ($dir in @(Get-ChildItem -LiteralPath $store -Directory)) {
        try {
            $files = @(Get-ChildItem -LiteralPath $dir.FullName -Recurse -File -Force)
            $infs = @($files | Where-Object Extension -eq '.inf' | ForEach-Object {
                $text = [IO.File]::ReadAllText($_.FullName)
                [pscustomobject]@{ Name = $_.Name; Text = $text; DriverVer = [regex]::Match($text, '(?im)^\s*DriverVer\s*=\s*([^;\r\n]+)').Groups[1].Value.Trim() }
            })
            $isBound = $bound.ContainsKey($dir.Name)
            $firmware = @($files | Where-Object { $_.Name -match $firmwareName }).Count -gt 0
            $platform = ($dir.Name + (@($infs | ForEach-Object Text) -join "`n")) -match $vendor
            if ($isBound -or $firmware -or $platform) {
                $version = [version]'0.0'
                $date = [DateTime]::MinValue
                foreach ($inf in $infs) {
                    $m = [regex]::Match($inf.DriverVer, '^\s*([^,]+),\s*([0-9.]+)')
                    $v = $null
                    $d = [DateTime]::MinValue
                    if ($m.Success -and [version]::TryParse($m.Groups[2].Value, [ref]$v) -and $v -gt $version) {
                        $version = $v
                        [void][DateTime]::TryParse($m.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d)
                        $date = $d
                    }
                }
                $family = @($infs | ForEach-Object Name | Sort-Object -Unique) -join ';'
                $selected += [pscustomobject]@{
                    Package = $dir.Name; Root = $dir.FullName; Files = $files; Family = $(if ($family) { $family } else { $dir.Name })
                    Infs = @($infs | Select-Object Name, DriverVer); Version = $version; Date = $date; Bound = $isBound; Newest = $false
                }
                foreach ($f in $files) { $script:estimated += $f.Length }
            }
            [pscustomobject]@{ Package = $dir.Name; Selected = $isBound -or $firmware -or $platform; Bound = $isBound; Firmware = $firmware; Vendor = $platform }
        } catch { AddIssue 'driver-store' "scan-failed-$($dir.Name)" $_ }
    })
    foreach ($group in @($selected | Group-Object Family)) {
        @($group.Group | Sort-Object -Property @{ Expression = 'Version'; Descending = $true }, @{ Expression = 'Date'; Descending = $true }, @{ Expression = 'Bound'; Descending = $true })[0].Newest = $true
    }
    WriteJson 'drivers/selection.json' $selection
    Write-Host ('Selected driver packages: {0:N2} GiB' -f ($estimated / 1GB))
    if ((Get-Volume -DriveLetter $letter).SizeRemaining -lt $estimated + 256MB) { throw 'The external drive lacks space for the selected driver packages.' }
    $files = New-Object 'Collections.Generic.List[object]'
    $packages = @(foreach ($pkg in $selected) {
        $failed = 0
        foreach ($f in $pkg.Files) {
            $within = $f.FullName.Substring($pkg.Root.Length + 1).Replace('\', '/')
            $file = "private/DriverStore/$($pkg.Package)/$within"
            try {
                [IO.File]::Copy($f.FullName, (OutPath $file))
                $files.Add([pscustomobject]@{ File = $file; Package = $pkg.Package; Bytes = $f.Length; SHA256 = ArtifactHash $file; SourceLastWriteUtc = $f.LastWriteTimeUtc.ToString('o') })
            } catch { $failed++; AddIssue 'driver-store' "copy-failed-$($pkg.Package)/$within" $_ }
        }
        [pscustomobject]@{ Package = $pkg.Package; Family = $pkg.Family; Infs = $pkg.Infs; Version = $pkg.Version.ToString(); Date = $pkg.Date.ToString('yyyy-MM-dd'); Bound = $pkg.Bound; Newest = $pkg.Newest; FailedFiles = $failed }
    })
    WriteJson 'drivers/packages.json' $packages
    WriteJson 'drivers/files.json' @($files)

    $needs = [ordered]@{
        GPU = @('gen70500_sqe.fw', 'gen70500_gmu.bin', 'qcdxkmsuc8380.mbn')
        Audio = @('qcadsp8380.mbn', 'adsp_dtbs.elf', 'adspr.jsn', 'adsps.jsn', 'adspua.jsn', 'battmgr.jsn', '*.acdb', '*wsa*')
        CDSP = @('qccdsp8380.mbn', 'cdsp_dtbs.elf', 'cdspr.jsn')
        FastRPC = @('fastrpc_shell*', '*skel.so*', 'libc++.so*', 'libc++abi.so*')
        WiFi = @('amss.bin', 'm3.bin', 'board-2.bin', 'regdb.bin')
        Bluetooth = @('hmtbtfw*.tlv', 'hmtnv*.bin')
        Video = @('qcvss8380.mbn')
        Camera = @('*camera*', '*chromatix*', '*sensor*')
    }
    $purposeOf = {
        param($name)
        $hit = @(foreach ($purpose in $needs.Keys) { if (@($needs[$purpose] | Where-Object { $name -like $_ }).Count) { $purpose } })
        if ($hit.Count) { $hit -join ',' } else { 'unclassified; check the package INF' }
    }
    WriteJson 'firmware/coverage.json' @(foreach ($purpose in $needs.Keys) {
        foreach ($pattern in $needs[$purpose]) {
            $found = @($files | Where-Object { [IO.Path]::GetFileName($_.File) -like $pattern })
            [pscustomobject]@{ Purpose = $purpose; Pattern = $pattern; Found = $found.Count; Files = @($found | Select-Object File, SHA256) }
            if (-not $found.Count) { AddIssue 'firmware' "$purpose-$pattern-not-found" }
        }
    })
    $draft = @('# Draft for proprietary-files.txt: relative path | source | SHA-256 | purpose', '# Choose the .cache/firmware path for each entry before copying; nothing here is deployed.')
    foreach ($f in $files) {
        $name = [IO.Path]::GetFileName($f.File)
        if ($name -notmatch '(?i)^fastrpc_shell|\.(mbn|elf|jsn|mdt|b[0-9a-f]{2}|bin|tlv|fw|acdb|so(\.[0-9.]+)?)$') { continue }
        $draft += '{0} | Windows DriverStore {1} | {2} | {3}' -f $name, $f.Package, $f.SHA256, (& $purposeOf $name)
    }
    [IO.File]::WriteAllLines((OutPath 'firmware/proprietary-files.draft.txt'), [string[]]$draft, $utf8)
}

$limits = @(
    'Raw ACPI tables are kept byte-exact for local use; only MSDM and SLIC are skipped. Structured reports omit serial, UUID and key fields; device identifiers are used internally for correlation.'
    'Windows returns one table per ACPI signature. Registry or acpidump output may add instances but cannot guarantee completeness; acpi/coverage.json counts gaps visible to Windows.'
    'USB4 routers are recorded from PnP and resources only; hub IOCTLs do not describe USB4 tunnels.'
    'Physical port labels come from the operator. Covering MMIO 0x0a000000 marks the controller expected for the right port; it is not a physical assignment by itself.'
    'Windows resource maps are not the UEFI memory map, the generated ADT or post-boot SMMU ownership.'
    'Driver packages under private/ are verbatim evidence; the newest package per INF family is a candidate, not a validated firmware choice.'
    'Nothing is installed, executed from a driver package, reset, written to the registry or firmware, or sent over the network.'
)
$elapsed = ([DateTime]::UtcNow - $started).TotalSeconds
WriteJson 'issues.json' @($issues)
WriteJson 'commands.json' @($commands)
$summary = @(
    'Lenovo Yoga Slim 7x (83ED) Windows inventory'
    "Started UTC: $($started.ToString('o'))"
    "Elapsed seconds: $([Math]::Round($elapsed))"
    "Selected driver package bytes: $estimated"
    "Issues: $($issues.Count)"
) + @($issues | ForEach-Object { "  $($_.Area): $($_.Reason)" }) + @('Limits:') + @($limits | ForEach-Object { "  $_" })
[IO.File]::WriteAllLines((OutPath 'summary.txt'), [string[]]$summary, $utf8)
$artifacts = @(Get-ChildItem -LiteralPath $out -Recurse -File -Force | ForEach-Object {
    $name = $_.FullName.Substring($out.Length + 1).Replace('\', '/')
    [pscustomobject]@{ File = $name; Bytes = $_.Length; SHA256 = ArtifactHash $name }
})
WriteJson 'manifest.json' ([ordered]@{
    Machine = 'LENOVO 83ED'; Collector = 'tools/collect-windows-inventory.ps1'; StartedUtc = $started.ToString('o'); ElapsedSeconds = $elapsed
    OutputPort = $OutputPort; MapUsbPorts = [bool]$MapUsbPorts; AcpiDump = [bool]$AcpiDump
    PowerShell = $PSVersionTable.PSVersion.ToString(); Clr = [Environment]::Version.ToString(); Architecture = $env:PROCESSOR_ARCHITECTURE; Tools = $toolVersions
    Issues = $issues.Count; Limits = $limits; Artifacts = $artifacts
})
Write-Host "Finished with $($issues.Count) issue(s). See $out\summary.txt."
if ($issues.Count) { exit 2 }
