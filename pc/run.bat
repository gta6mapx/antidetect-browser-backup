@echo off
REM ============================================================
REM Anti-Detect Browser - Chalao (dashboard start)
REM ============================================================
setlocal
cd /d "%~dp0\.."

REM --- Kaunsa build start ho raha hai, console mein saaf dikhe ---
set BUILD=unknown
for /f "delims=" %%i in ('git rev-parse --short HEAD 2^>nul') do set BUILD=%%i
echo.
echo  Build: %BUILD%

REM --- Port 8765 pehle se busy hai to doosra dashboard MAT chalao ---
REM Purana process port par baitha purana code serve karta rahega
REM aur naya wala port na milne par band ho jayega. Yahi woh
REM "update hua lekin fix nahi howa" wali ghalatfehmi hai.
netstat -ano | findstr /C:":8765" | findstr /C:"LISTENING" >nul 2>&1
if not errorlevel 1 goto PORT_BUSY

if not exist .venv (
    echo  Pehle pc\setup.bat chalao - one-time setup.
    pause
    exit /b 1
)

call .venv\Scripts\activate.bat
set PYTHONPATH=%CD%\vendor
where node >nul 2>&1
if not errorlevel 1 set PLAYWRIGHT_NODEJS_PATH=node

echo.
echo  Dashboard start ho raha hai: http://127.0.0.1:8765
echo  Band karne ke liye Ctrl+C dabao.
echo.
python -m src.gui.server
pause
exit /b 0

:PORT_BUSY
echo.
echo  ============================================================
echo   WARNING: Dashboard PEHLE SE CHAL RAHA HAI - port 8765 busy
echo  ============================================================
echo.
echo  Doosra dashboard start NAHI hoga. Jo pehle se chal raha
echo  hai wahi chalega aur wahi code dikhayega - naya code NAHI.
echo.
echo  Pehle purana dashboard band karo:
echo    1. Purani dashboard wali window mein Ctrl+C dabao, YA
echo    2. Us window ko band kar do, YA
echo    3. Task Manager mein python.exe ko End task karo.
echo.
echo  Phir run.bat DOBARA chalao.
echo.
pause
exit /b 1
