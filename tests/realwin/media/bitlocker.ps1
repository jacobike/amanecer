# BitLocker test volumes written by Windows itself (run by hand, elevated, after run.ps1 has finished).
# A 1 GiB disk gets two NTFS data volumes with known files, then:
#   X: XTS-AES 128 (default method), recovery-password protector + external key (.BEK)
#   Y: AES-CBC 256, password protector + recovery-password protector
# Full encryption (not used-space-only). Truth (recovery passwords, password, files, offsets) -> O:\bitlocker.json.
# Synthetic test volumes: storing their keys in the manifest is intended.
$ErrorActionPreference = "Continue"
Start-Transcript -Append -Path O:\bitlocker-transcript.txt
$d = Get-Disk | Where-Object { $_.Size -eq 1GB } | Select-Object -First 1
Initialize-Disk -Number $d.Number -PartitionStyle GPT -ErrorAction SilentlyContinue
$px = New-Partition -DiskNumber $d.Number -Size 440MB -DriveLetter X
$py = New-Partition -DiskNumber $d.Number -UseMaximumSize -DriveLetter Y
Format-Volume -DriveLetter X -FileSystem NTFS -NewFileSystemLabel BLXTS -Confirm:$false | Out-Null
Format-Volume -DriveLetter Y -FileSystem NTFS -NewFileSystemLabel BLCBC -Confirm:$false | Out-Null
function Fill($L, $seed) {
    $rng = [System.Random]::new($seed); $h = @{}
    New-Item -ItemType Directory -Force "${L}:\docs" | Out-Null
    for ($i = 0; $i -lt 40; $i++) {
        $n = $rng.Next(500, 2MB); $b = New-Object byte[] $n; $rng.NextBytes($b)
        if ($i % 2 -eq 0) { for ($k = 0; $k -lt $n; $k++) { $b[$k] = [byte](97 + ($b[$k] % 26)) } }
        $rel = "docs/f{0}_{1:d3}.{2}" -f $seed, $i, @("txt", "bin")[$i % 2]
        [IO.File]::WriteAllBytes("${L}:\$rel", $b)
        $h[$rel] = (Get-FileHash -Algorithm SHA256 "${L}:\$rel").Hash.ToLower()
    }
    return $h
}
$fx = Fill X 31; $fy = Fill Y 32
$pw = "amanecer-Test-1234"
$sec = ConvertTo-SecureString $pw -AsPlainText -Force
Enable-BitLocker -MountPoint X: -EncryptionMethod XtsAes128 -RecoveryPasswordProtector | Out-Null
Add-BitLockerKeyProtector -MountPoint X: -RecoveryKeyProtector -RecoveryKeyPath O:\ | Out-Null
Enable-BitLocker -MountPoint Y: -EncryptionMethod Aes256 -PasswordProtector -Password $sec | Out-Null
Add-BitLockerKeyProtector -MountPoint Y: -RecoveryPasswordProtector | Out-Null
do { Start-Sleep 20; $v = Get-BitLockerVolume X:, Y:; $v | ForEach-Object { "$($_.MountPoint) $($_.EncryptionPercentage)%" } }
while (($v | Where-Object { $_.VolumeStatus -ne "FullyEncrypted" }).Count -gt 0)
manage-bde -status | Out-File O:\bitlocker-status.txt
manage-bde -protectors -get X: | Out-File -Append O:\bitlocker-status.txt
manage-bde -protectors -get Y: | Out-File -Append O:\bitlocker-status.txt
$T = @{ disk_size = $d.Size; password = $pw; volumes = @() }
foreach ($m in @(@("X", $px, $fx, "XtsAes128"), @("Y", $py, $fy, "Aes256"))) {
    $L, $p, $files, $meth = $m
    $bv = Get-BitLockerVolume "${L}:"
    $T.volumes += @{ letter = $L; partition_offset = $p.Offset; partition_size = $p.Size; method_requested = $meth;
        method = "$($bv.EncryptionMethod)"; status = "$($bv.VolumeStatus)"; files = $files;
        protectors = @($bv.KeyProtector | ForEach-Object { @{ type = "$($_.KeyProtectorType)"; id = $_.KeyProtectorId;
            recovery_password = $_.RecoveryPassword; key_file = $_.KeyFileName } }) }
}
$T | ConvertTo-Json -Depth 6 | Out-File O:\bitlocker.json
Get-ChildItem O:\*.BEK | ForEach-Object { "BEK: $($_.Name)" }
"BITLOCKER DONE" | Out-File O:\BITLOCKER-DONE.txt
Stop-Transcript
Stop-Computer -Force
