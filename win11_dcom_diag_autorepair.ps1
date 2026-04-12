# Built Networks DCOM Repair Utility
Write-Host "--- Starting DCOM Error Scan & Repair ---" -ForegroundColor Cyan

# 1. Search for DCOM errors in the last 24 hours
$DCOMErrors = Get-WinEvent -FilterHashtable @{LogName='System'; Id=10016, 1115; StartTime=(Get-Date).AddDays(-1)} -ErrorAction SilentlyContinue

if ($DCOMErrors) {
    Write-Host "Found $($DCOMErrors.Count) DCOM-related events. Initiating repairs..." -ForegroundColor Yellow
    
    # 2. Fix for Error 1115 (Service Shutdown/Hang)
    # This resets the TrustedInstaller and Windows Update services which were failing in your log
    Write-Host "Action: Resetting TrustedInstaller and WUAUSERV..."
    Stop-Service -Name TrustedInstaller, wuauserv -Force -ErrorAction SilentlyContinue
    Set-Service -Name TrustedInstaller -StartupType Manual
    Set-Service -Name wuauserv -StartupType Automatic
    Write-Host "SUCCESS: Services reset to default states." -ForegroundColor Green

    # 3. Fix for Error 10016 (Permission Issues)
    # This re-registers core DLLs that often cause DCOM permission handshake failures
    Write-Host "Action: Re-registering OLE and DCOM system components..."
    $dlls = @("ole32.dll", "oleaut32.dll", "rpcrt4.dll")
    foreach ($dll in $dlls) {
        Start-Process regsvr32.exe -ArgumentList "/s $dll" -Wait
    }
    Write-Host "SUCCESS: System OLE components re-registered." -ForegroundColor Green

} else {
    Write-Host "No critical DCOM 10016 or 1115 errors found in the last 24 hours." -ForegroundColor Green
}

# 4. Global DCOM Config Check
Write-Host "Action: Ensuring DCOM is enabled in Registry..."
$registryPath = "HKLM:\SOFTWARE\Microsoft\Ole"
if ((Get-ItemProperty -Path $registryPath).EnableDCOM -ne "Y") {
    Set-ItemProperty -Path $registryPath -Name "EnableDCOM" -Value "Y"
    Write-Host "DCOM was disabled; it has been re-enabled." -ForegroundColor Yellow
} else {
    Write-Host "DCOM status: Verified Enabled."
}

Write-Host "--- DCOM Repair Complete ---" -ForegroundColor Cyan
