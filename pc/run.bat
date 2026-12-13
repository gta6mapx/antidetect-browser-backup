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
if exist BUILD.txt for /f "delims=" %%i in (BUILD.txt) do echo  Package: %%i

REM --- Port 8765 pehle se busy hai to doosra dashboard MAT chalao ---
REM Purana process port par baitha purana code serve karta rahega
REM aur naya wala port na milne par band ho jayega. Yahi woh
REM "update hua lekin fix nahi howa" wali ghalatfehmi hai.
REM Exact match ":8765 " - 18765/87650 wali ports dashboard nahi.
netstat -ano | findstr /C:":8765 " | findstr /C:"LISTENING" >nul 2>&1
if not errorlevel 1 goto PORT_BUSY

if exist ".venv\Scripts\activate.bat" goto VENV_OK
echo  Pehle pc\setup.bat chalao - one-time setup.
echo  (.venv nahi mila ya adhoora hai; system Python se dashboard
echo   NAHI chalaya jayega.)
pause
exit /b 1

:VENV_OK
call .venv\Scripts\activate.bat
REM --- Dependencies missing/mismatch hon to khud install kar lo ---
REM Sirf 2 package probe karna kafi nahi tha: nayi dependency
REM (openpyxl, mcp, geoip2...) missing ho to dashboard import par
REM crash hota tha aur repair ka koi rasta nahi tha. Ab asal
REM imports probe hote hain + pip check; pip fail ho to dashboard
REM start NAHI hoga (adhoore packages par chalana jhoot hai).
python -c "import psutil, cryptography, fastapi, uvicorn, geoip2, mcp, openpyxl, yaml, requests" >nul 2>&1
if errorlevel 1 goto HEAL_DEPS
python -m pip check >nul 2>&1
if errorlevel 1 goto HEAL_DEPS
goto DEPS_OK

:HEAL_DEPS
echo  Dependencies update ho rahi hain, thoda intezaar...
pip install -r requirements.txt -q
if %ERRORLEVEL%==0 goto HEAL_CHECK
echo.
echo  ERROR: Dependencies install fail huin. Internet check karke
echo  pc\setup.bat chalao. Dashboard start NAHI hua.
pause
exit /b 1

:HEAL_CHECK
python -c "import psutil, cryptography, fastapi, uvicorn, geoip2, mcp, openpyxl, yaml, requests" >nul 2>&1
if %ERRORLEVEL%==0 goto DEPS_OK
echo.
echo  ERROR: Dependencies ab bhi adhoori hain. pc\setup.bat chalao.
echo  Dashboard start NAHI hua.
pause
exit /b 1

:DEPS_OK
set "PYTHONPATH=%CD%\vendor"
where node >nul 2>&1
if not errorlevel 1 set "PLAYWRIGHT_NODEJS_PATH=node"

echo.
echo  Dashboard start ho raha hai: http://127.0.0.1:8765
echo  Band karne ke liye Ctrl+C dabao.
echo.
python -m src.gui.server
set SERVER_RC=%ERRORLEVEL%
if not "%SERVER_RC%"=="0" echo.
if not "%SERVER_RC%"=="0" echo  Dashboard error ke sath band hua (code %SERVER_RC%). Upar wala error screenshot bhejo.
pause
exit /b %SERVER_RC%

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
