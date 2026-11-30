# Containers written by Hyper-V itself (New-VHD, Checkpoint-VM) on an NTFS host volume, deleted,
# then the host disk imaged. Run as SYSTEM or an administrator on a Windows Server host with the
# Hyper-V role and one empty data disk of $HostGiB GiB. Everything it writes is synthetic.
#
#   hyperv.ps1 -Out C:\cap [-HostGiB 8]
#
# Writes into -Out: case-<name>.json (what Windows recorded before the deletion: extents, SHA-256
# of the container and of every guest file), host-HOSTHV.json, getvhd-<name>.json, windows.json,
# transcript.txt, and host.raw.gz (the whole host disk after deletion and aging).
param([string]$Out = "C:\cap", [int]$HostGiB = 8)
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force $Out | Out-Null
Start-Transcript -Path "$Out\transcript.txt" -Force
function Save($name, $obj) { $obj | ConvertTo-Json -Depth 6 | Out-File -Encoding utf8 "$Out\$name.json" }

Save "windows" (Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture)
Save "hyperv" @{ module = (Get-Module -ListAvailable Hyper-V | Select-Object -First 1).Version.ToString()
                 vmms = (Get-Item "$env:windir\System32\vmms.exe").VersionInfo.ProductVersion }

# --- host volume ---
$d = Get-Disk | Where-Object { $_.Size -eq $HostGiB * 1GB -and $_.PartitionStyle -eq "RAW" } | Select-Object -First 1
if (-not $d) { throw "no empty $HostGiB GiB disk" }
# Zero the disk first. A disk that held other data keeps it in the space this script never
# writes, and that data does not compress: the image would be close to the full disk size.
$z = [IO.File]::Open("\\.\PhysicalDrive$($d.Number)", "Open", "Write", "ReadWrite")
$zero = New-Object byte[] (4MB); [long]$done = 0
while ($done -lt $d.Size) {
    $n = [int][Math]::Min([long]$zero.Length, [long]$d.Size - $done)
    $z.Write($zero, 0, $n); $done += $n
}
$z.Flush(); $z.Close()
Initialize-Disk -Number $d.Number -PartitionStyle GPT
$p = New-Partition -DiskNumber $d.Number -UseMaximumSize -DriveLetter H
Format-Volume -DriveLetter H -FileSystem NTFS -NewFileSystemLabel HOSTHV -Confirm:$false -Force | Out-Null
$v = Get-Volume -DriveLetter H
Save "host-HOSTHV" @{ label = "HOSTHV"; disk_size = $d.Size; partition_offset = $p.Offset; fs = $v.FileSystem
                      cluster = $v.AllocationUnitSize; letter = "H" }
fsutil behavior set DisableDeleteNotify 1 | Out-Null
fsutil fsinfo ntfsinfo H: | Out-File "$Out\fsinfo-H.txt"

# --- deterministic content (as in run.ps1) ---
$WORDS = "table window river stone paper garden letter number colour morning winter summer bridge market corner signal engine harbour".Split(" ")
function Content($rng, $n, $kind) {
    if ($kind -eq 0) {
        $sb = New-Object System.Text.StringBuilder
        while ($sb.Length -lt $n) { [void]$sb.Append($WORDS[$rng.Next($WORDS.Length)]).Append(' ') }
        return [System.Text.Encoding]::ASCII.GetBytes($sb.ToString().Substring(0, $n))
    }
    $b = New-Object byte[] $n; $rng.NextBytes($b); return $b
}
$script:fillN = 0
function Filler($dir, $mb, $rng) {
    $script:fillN++
    New-Item -ItemType Directory -Force $dir | Out-Null
    $f = Join-Path $dir ("fill_{0:d4}.bin" -f $script:fillN)
    $b = New-Object byte[] ([int]($mb * 1MB)); $rng.NextBytes($b); [IO.File]::WriteAllBytes($f, $b)
    return $f
}
# $count files into guest volume $g, a host filler every 3 files (so the container grows in pieces)
function FillGuest($g, $count, $seed, $hostdir, $maxkb) {
    $rng = [System.Random]::new($seed)
    $dirs = "docs", "data", "photos\2024", "archive\old"
    for ($i = 0; $i -lt $count; $i++) {
        $dir = Join-Path "${g}:\" $dirs[$i % $dirs.Length]
        New-Item -ItemType Directory -Force $dir | Out-Null
        $kind = $i % 3; $n = $rng.Next(600, $maxkb * 1024)
        $ext = @(".txt", ".bin", ".dat")[$kind]
        [IO.File]::WriteAllBytes((Join-Path $dir ("f{0}_{1:d4}{2}" -f $seed, $i, $ext)), (Content $rng $n $kind))
        if ($hostdir -and ($i % 3 -eq 2)) { Filler $hostdir ($rng.Next(1, 6)) $rng | Out-Null }
    }
}
function Hashes($g) {
    $h = @{}
    Get-ChildItem -Recurse -File "${g}:\" -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -notmatch 'System Volume Information' } | ForEach-Object {
            $h[$_.FullName.Substring(3).Replace('\', '/')] = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower() }
    return $h
}
function MountNew($path) {            # a new disk: GPT, one NTFS partition at G:
    $disk = Mount-VHD -Path $path -Passthru | Get-Disk
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter G
    Format-Volume -DriveLetter G -FileSystem NTFS -NewFileSystemLabel GUEST -Confirm:$false -Force | Out-Null
    return $part.Offset
}
function MountOld($path) {            # an existing disk: its data partition at G:
    $disk = Mount-VHD -Path $path -Passthru | Get-Disk
    Start-Sleep 3
    $part = Get-Partition -DiskNumber $disk.Number | Where-Object Type -eq Basic | Select-Object -First 1
    if ($part.DriveLetter -ne "G") { $part | Set-Partition -NewDriveLetter G }
    return $part.Offset
}
function Unmount($path) { Write-VolumeCache G; Dismount-VHD -Path $path; Start-Sleep 2 }
function Record($name, $path, $files, $poff, $extra) {
    $c = @{ path = $path; host = "HOSTHV"; size = (Get-Item $path).Length
            sha256 = (Get-FileHash -Algorithm SHA256 $path).Hash.ToLower()
            extents = (fsutil file queryextents $path) -join "`n"
            file_id = (fsutil file queryfileid $path) -join " "
            files = $files; partition_offset = $poff }
    if ($extra) { foreach ($k in $extra.Keys) { $c[$k] = $extra[$k] } }
    Save "case-$name" $c
    Save "getvhd-$name" (Get-VHD -Path $path | Select-Object Path, VhdFormat, VhdType, FileSize, Size, BlockSize,
        LogicalSectorSize, PhysicalSectorSize, ParentPath, FragmentationPercentage)
    "case $name : $($c.size) bytes, $($files.Count) files"
}

# --- pre-age the host: fillers, every other one deleted (holes for the fixed disk) ---
$hr = [System.Random]::new(7)
$pre = @(); for ($i = 0; $i -lt 40; $i++) { $pre += Filler "H:\pre" ($hr.Next(2, 10)) $hr }
for ($i = 0; $i -lt 40; $i += 2) { Remove-Item $pre[$i] }
New-Item -ItemType Directory -Force H:\vm | Out-Null

# 1. dynamic VHDX, interleaved growth
New-VHD -Path H:\vm\dyn.vhdx -SizeBytes 1GB -Dynamic | Out-Null
$poff = MountNew H:\vm\dyn.vhdx; FillGuest G 140 31 "H:\age1" 1200; $files = Hashes G; Unmount H:\vm\dyn.vhdx
Record "hv-vhdx-dynamic" H:\vm\dyn.vhdx $files $poff @{ format = "vhdx" }

# 2. fixed VHDX (preallocated into the holes)
New-VHD -Path H:\vm\fixed.vhdx -SizeBytes 256MB -Fixed | Out-Null
$poff = MountNew H:\vm\fixed.vhdx; FillGuest G 80 32 $null 1200; $files = Hashes G; Unmount H:\vm\fixed.vhdx
Record "hv-vhdx-fixed" H:\vm\fixed.vhdx $files $poff @{ format = "vhdx" }

# 3. dynamic VHD
New-VHD -Path H:\vm\dyn.vhd -SizeBytes 512MB -Dynamic | Out-Null
$poff = MountNew H:\vm\dyn.vhd; FillGuest G 100 33 "H:\age1" 1000; $files = Hashes G; Unmount H:\vm\dyn.vhd
Record "hv-vhd-dynamic" H:\vm\dyn.vhd $files $poff @{ format = "vhd" }

# 4. a virtual machine's disk and a standard checkpoint of it: base.vhdx <- *.avhdx
New-VHD -Path H:\vm\base.vhdx -SizeBytes 512MB -Dynamic | Out-Null
$poff = MountNew H:\vm\base.vhdx; FillGuest G 70 34 "H:\age1" 1000; $before = Hashes G; Unmount H:\vm\base.vhdx
$bsha = (Get-FileHash -Algorithm SHA256 H:\vm\base.vhdx).Hash.ToLower()
$bext = (fsutil file queryextents H:\vm\base.vhdx) -join "`n"
$bsize = (Get-Item H:\vm\base.vhdx).Length
New-VM -Name cap -Generation 2 -MemoryStartupBytes 512MB -NoVHD -Path H:\vmcfg | Out-Null
Set-VM -Name cap -CheckpointType Standard -AutomaticCheckpointsEnabled $false
Add-VMHardDiskDrive -VMName cap -Path H:\vm\base.vhdx
Save "vm-before" (Get-VMHardDiskDrive -VMName cap | Select-Object Path, ControllerType, ControllerNumber, ControllerLocation)
Checkpoint-VM -Name cap -SnapshotName s1
# the machine's disk path changes to the new AVHDX a moment after the cmdlet returns
for ($i = 0; $i -lt 60; $i++) {
    $child = (Get-VMHardDiskDrive -VMName cap).Path
    if ($child -match '\.avhdx$') { break }
    Start-Sleep 2
}
Save "vm-after" @{ disk = $child; checkpoints = @(Get-VMSnapshot -VMName cap | Select-Object Name, SnapshotType, CreationTime) }
"checkpoint disk: $child"
if ($child -notmatch '\.avhdx$') { throw "the checkpoint did not create an AVHDX: $child" }
# the machine is off: its current disk (the AVHDX) is written through the host's VHD stack
MountOld $child | Out-Null
FillGuest G 50 35 "H:\age1" 1000
$rng = [System.Random]::new(99)        # rewrite some of the parent's files in the child
Get-ChildItem -Recurse -File G:\docs | Sort-Object FullName | Select-Object -First 8 |
    ForEach-Object { [IO.File]::WriteAllBytes($_.FullName, (Content $rng 20000 1)) }
$files = Hashes G; Unmount $child
Record "hv-avhdx-checkpoint" $child $files $poff @{ format = "vhdx"; chain = $true; files_before = $before
    parent = @{ path = "H:\vm\base.vhdx"; sha256 = $bsha; extents = $bext; size = $bsize } }

# --- deletion and aging ---
Get-ChildItem -Recurse -File H:\vm, H:\vmcfg | Select-Object FullName, Length | ConvertTo-Json | Out-File "$Out\files-before-delete.json"
# The disk files are deleted directly, with the machine still registered: removing the machine
# first would merge the checkpoint into its parent and delete the AVHDX.
Remove-Item H:\vm\dyn.vhdx, H:\vm\fixed.vhdx, H:\vm\dyn.vhd, $child, H:\vm\base.vhdx
$ar = [System.Random]::new(72)
$fs = @(); for ($i = 0; $i -lt 20; $i++) { $fs += Filler "H:\age2" ($ar.Next(1, 5)) $ar }
for ($i = 0; $i -lt 20; $i += 3) { Remove-Item $fs[$i] }
Get-ChildItem -Recurse -File H:\ -ErrorAction SilentlyContinue | Select-Object FullName, Length | ConvertTo-Json | Out-File "$Out\files-after.json"
Write-VolumeCache H
fsutil volume dismount H: | Out-Null
Set-Disk -Number $d.Number -IsOffline $true

# --- image the host disk ---
$src = [IO.File]::Open("\\.\PhysicalDrive$($d.Number)", "Open", "Read", "ReadWrite")
$dst = [IO.File]::Create("$Out\host.raw.gz")
$gz = New-Object IO.Compression.GZipStream($dst, [IO.Compression.CompressionLevel]::Fastest)
$sha = [Security.Cryptography.SHA256]::Create()
$buf = New-Object byte[] (4MB); $total = 0
while ($total -lt $d.Size) {
    $n = $src.Read($buf, 0, [int][Math]::Min([long]$buf.Length, [long]$d.Size - $total))
    if ($n -le 0) { break }
    $gz.Write($buf, 0, $n); [void]$sha.TransformBlock($buf, 0, $n, $null, 0); $total += $n
}
[void]$sha.TransformFinalBlock($buf, 0, 0); $gz.Close(); $dst.Close(); $src.Close()
Save "host-image" @{ bytes = $total; sha256 = (-join ($sha.Hash | ForEach-Object { $_.ToString("x2") })) }
"imaged $total bytes"
"DONE" | Out-File "$Out\DONE.txt"
Stop-Transcript
