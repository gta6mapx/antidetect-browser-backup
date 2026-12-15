@echo off
setlocal
cd /d "%~dp0\.."
REM ============================================================
REM Anti-Detect Browser - Network Diagnostic
REM ============================================================
echo.
echo  ===== Network Diagnostic =====
echo.
echo  [1] Windows Proxy Settings:
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable 2>nul
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyServer 2>nul
echo.
echo  [2] Testing DNS (google.com):
nslookup google.com 2>&1 | findstr /C:"Name:" /C:"Addresses:" /C:"Address:"
echo.
echo  [3] Testing connection to 8.8.8.8:
REM TTL= har Windows language mein ek jaisa hota hai; "Reply"
REM sirf English Windows par milta hai (lane9 F12).
ping -n 2 8.8.8.8 2>&1 | findstr /C:"Reply" /C:"TTL=" /C:"Request" /C:"Packets"
echo.
echo  [4] Hosts file (check for 127.0.0.1 redirects):
findstr /v "^#" "%SystemRoot%\System32\drivers\etc\hosts" | findstr /v "^$" 2>nul
echo.
echo  [5] Firefox profiles:
dir "%APPDATA%\Mozilla\Firefox\Profiles" 2>nul | findstr "DIR"
echo.
echo  ===== Done =====
echo  Is output ka screenshot bhejo!
echo  (Hosts wali lines screenshot se pehle khud dekh lo.)
pause
exit /b 0
