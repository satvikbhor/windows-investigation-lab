<#
  PHASE 1 — Create the isolated victim VM
  =========================================
  Run this on the HOST (your real machine), once the Windows 11 ISO has
  finished downloading to your Downloads folder.

  WHY EACH SETTING BELOW:
  - EFI firmware + TPM 2.0 + Secure Boot: Windows 11 actually requires these.
    Rather than bypassing the check (a common shortcut), VirtualBox can
    emulate real TPM 2.0 and Secure Boot, so the VM is a genuine, fully
    compliant Windows 11 install - closer to a real target machine.
  - 4096MB RAM / 2 CPUs: modest but workable; this host only has ~3GB free
    at any given time, so we don't over-allocate.
  - NAT networking (not bridged): NAT means the VM can reach the internet
    for Windows Update / tool downloads, but devices on your real LAN can't
    see or reach the VM, and the VM can't see your LAN either - no lateral
    movement risk. We'll switch this to fully offline before Phase 3's
    incident simulation, as an extra precaution.
  - Disk on D:\WILR-Lab\VMs: keeps this off the nearly-full C: drive.
#>

param(
    [string]$IsoFolder = "$env:USERPROFILE\Downloads",
    [string]$LabRoot = "D:\WILR-Lab"
)

$ErrorActionPreference = "Stop"
$VBoxManage = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$VMName = "WILR-Victim"
$DiskPath = "$LabRoot\VMs\$VMName\$VMName.vdi"

# Auto-detect the downloaded ISO instead of assuming a filename - Microsoft
# names these things like "Win11_24H2_English_x64.iso", not anything fixed.
$IsoCandidate = Get-ChildItem $IsoFolder -Filter "*.iso" -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match "^Win(dows)?.?11" } |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $IsoCandidate) {
    Write-Warning "No Windows 11 ISO found in $IsoFolder - make sure the download finished, then re-run."
    exit 1
}
$IsoPath = $IsoCandidate.FullName
Write-Host "Using ISO: $IsoPath"

Write-Host "[1/6] Creating VM definition..."
& $VBoxManage createvm --name $VMName --ostype "Windows11_64" --register

Write-Host "[2/6] Configuring hardware (RAM, CPU, EFI, TPM, Secure Boot)..."
& $VBoxManage modifyvm $VMName --memory 4096 --cpus 2 --vram 128 `
    --chipset ich9 --firmware efi --tpm-type 2.0 --graphicscontroller vmsvga
if ($LASTEXITCODE -ne 0) { throw "modifyvm failed - none of the hardware settings were applied" }

# Secure Boot needs a platform key enrolled before it can be switched on.
& $VBoxManage modifynvram $VMName inituefivarstore
& $VBoxManage modifynvram $VMName enrollorclpk
& $VBoxManage modifynvram $VMName enrollmssignatures
& $VBoxManage modifynvram $VMName secureboot --enable
if ($LASTEXITCODE -ne 0) { throw "Could not enable Secure Boot" }

Write-Host "[3/6] Configuring NAT networking (internet, but isolated from your LAN)..."
& $VBoxManage modifyvm $VMName --nic1 nat

Write-Host "[4/6] Creating 80GB virtual disk..."
New-Item -ItemType Directory -Force -Path (Split-Path $DiskPath) | Out-Null
& $VBoxManage createmedium disk --filename $DiskPath --size 81920 --format VDI

Write-Host "[5/6] Attaching storage controllers, disk, and the Windows ISO..."
& $VBoxManage storagectl $VMName --name "SATA" --add sata --controller IntelAhci
& $VBoxManage storageattach $VMName --storagectl "SATA" --port 0 --device 0 --type hdd --medium $DiskPath
& $VBoxManage storagectl $VMName --name "IDE" --add ide
& $VBoxManage storageattach $VMName --storagectl "IDE" --port 0 --device 0 --type dvddrive --medium $IsoPath

# Attach the autounattend.xml as a second, small virtual floppy/ISO so Windows
# Setup finds it automatically and installs hands-free.
Write-Host "[6/6] Attaching the unattended-install answer file..."
& $VBoxManage storageattach $VMName --storagectl "IDE" --port 1 --device 0 --type dvddrive --medium "$LabRoot\VMs\autounattend.iso"

& $VBoxManage modifyvm $VMName --boot1 dvd --boot2 disk --boot3 none --boot4 none

Write-Host ""
Write-Host "Done. Start the VM with:"
Write-Host "  `"$VBoxManage`" startvm $VMName"
Write-Host "You may still need to click through the language, product key and edition screens."
