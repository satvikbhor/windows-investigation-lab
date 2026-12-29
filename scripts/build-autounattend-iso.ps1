<#
  Packages autounattend.xml alone into a small ISO, using Windows' built-in
  IMAPI2FS component (no extra tools needed). Windows Setup automatically
  scans every attached disc/drive for a root-level autounattend.xml, which
  is why phase1-create-vm.ps1 attaches this ISO as a second optical drive
  alongside the Windows installer ISO.
#>

param([string]$LabRoot = "D:\WILR-Lab")

$ErrorActionPreference = "Stop"
$sourceXml = Join-Path $PSScriptRoot "autounattend.xml"
$destIso = "$LabRoot\VMs\autounattend.iso"
$stagingDir = "$LabRoot\VMs\autounattend-staging"

# Stage the XML alone in its own folder so the ISO root contains ONLY
# autounattend.xml (Windows Setup expects it at the disc's root).
Remove-Item $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stagingDir | Out-Null
Copy-Item $sourceXml -Destination (Join-Path $stagingDir "autounattend.xml")

# IStream's Read() has an out-parameter the PowerShell COM binder can't call
# directly, so we bridge it through a tiny C# helper that exposes it as a
# normal .NET Stream.
Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices.ComTypes;

public class IsoStreamReader {
    public static void SaveToFile(object comStreamObj, string path) {
        IStream comStream = (IStream)comStreamObj;
        byte[] buffer = new byte[65536];
        using (FileStream fs = new FileStream(path, FileMode.Create, FileAccess.Write)) {
            while (true) {
                int bytesRead = Marshal2.ReadStream(comStream, buffer, buffer.Length);
                if (bytesRead <= 0) break;
                fs.Write(buffer, 0, bytesRead);
            }
        }
    }
}

public static class Marshal2 {
    public static int ReadStream(IStream stream, byte[] buffer, int count) {
        IntPtr bytesReadPtr = Marshal2Helper.Alloc();
        try {
            stream.Read(buffer, count, bytesReadPtr);
            int read = Marshal2Helper.ReadInt(bytesReadPtr);
            return read;
        } finally {
            Marshal2Helper.Free(bytesReadPtr);
        }
    }
}

public static class Marshal2Helper {
    public static IntPtr Alloc() { return System.Runtime.InteropServices.Marshal.AllocHGlobal(8); }
    public static int ReadInt(IntPtr p) { return System.Runtime.InteropServices.Marshal.ReadInt32(p); }
    public static void Free(IntPtr p) { System.Runtime.InteropServices.Marshal.FreeHGlobal(p); }
}
"@

$fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$fsi.FileSystemsToCreate = 3   # ISO9660 + Joliet
$fsi.VolumeName = "AUTOUNATTEND"
$fsi.Root.AddTree($stagingDir, $false) | Out-Null

$resultImage = $fsi.CreateResultImage()
[IsoStreamReader]::SaveToFile($resultImage.ImageStream, $destIso)

Write-Host "Built $destIso"
Get-Item $destIso | Select-Object FullName, Length
