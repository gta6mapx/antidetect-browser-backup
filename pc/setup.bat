@echo off
REM ============================================================
REM Anti-Detect Browser - Windows Setup (one-time)
REM Ye script: Python 3.12-3.14 check -> venv -> deps -> browsers
REM             -> GeoIP database -> ready
REM Honesty rule: koi bhi zaroori step fail ho to aakhir mein
REM "Setup complete" NAHI print hota - "ADHOORA" print hota hai
REM aur exit code 1 hota hai. Dobara chalane se baqi steps ho
REM jate hain (jo ho gaya woh dobara download nahi hota).
REM Dashboard/profile browser chalte hue setup REFUSE hota hai
REM (update/rollback ki tarah) - warna .venv delete/pip install
REM chalte process ke neeche files badal deta hai (lane9 F1).
REM ============================================================
setlocal EnableDelayedExpansion
cd /d "%~dp0\.."
set FAIL=0

REM Exact port match: ":8765 " (trailing space) taake 18765 / 87650
REM jaisi doosri ports ghalti se dashboard na samjhi jayen.
netstat -ano | findstr /C:":8765 " | findstr /C:"LISTENING" >nul 2>&1
if errorlevel 1 goto SETUP_DASHBOARD_NOT_RUNNING
echo.
echo  ============================================================
echo   SETUP REFUSED: Dashboard ABHI CHAL RAHA HAI - port 8765 busy
echo  ============================================================
echo.
echo  Pehle dashboard band karo - us window mein Ctrl+C dabao -
echo  phir setup.bat dobara chalao. Chalte dashboard par setup
echo  karne se purana code + nayi files mix ho jati hain.
echo.
pause
exit /b 1

:SETUP_DASHBOARD_NOT_RUNNING
tasklist /FI "IMAGENAME eq camoufox.exe" 2>nul | findstr /I /C:"camoufox.exe" >nul 2>&1
if errorlevel 1 goto SETUP_NO_CAMOUFOX
echo.
echo  SETUP REFUSED: Camoufox profile browser ABHI CHAL RAHA HAI.
echo  Pehle saare profiles band karo, phir setup.bat dobara chalao.
echo.
pause
exit /b 1

:SETUP_NO_CAMOUFOX
REM Patchright Chromium profiles chrome.exe chalate hain jo
REM %LOCALAPPDATA%\ms-playwright ke andar hota hai. Sirf wahi
REM chrome.exe roko - user ka apna Chrome false-positive nahi hona
REM chahiye, is liye path se scope kiya hai (lane9 F6).
powershell -NoProfile -Command "if (Get-Process chrome -ErrorAction SilentlyContinue | Where-Object { $_.Path -like '*\ms-playwright\*' -or $_.Path -like '*\chromium-*\chrome.exe' }) { exit 0 } else { exit 1 }" >nul 2>&1
if %ERRORLEVEL%==0 goto SETUP_CHROME_RUNNING
goto SETUP_NO_BROWSER

:SETUP_CHROME_RUNNING
echo.
echo  SETUP REFUSED: Chromium profile browser ABHI CHAL RAHA HAI.
echo  Pehle saare profiles band karo, phir setup.bat dobara chalao.
echo.
pause
exit /b 1

:SETUP_NO_BROWSER
echo.
echo  [1/6] Python 3.12-3.14 check kar rahe hain...
REM Pinned packages ke wheels 3.12, 3.13 aur 3.14 teeno ke liye
REM verified hain (2026-12-15). Is PC par 3.14 hai - wahi chalega,
REM doosra Python install karne ki zaroorat nahi (lane9 F2).
REM Mojooda .venv agar range mein hai to wahi rakho, delete MAT karo.
if not exist ".venv\Scripts\python.exe" goto FIND_PYTHON
.venv\Scripts\python.exe -c "import sys; sys.exit(0 if (3,12) <= sys.version_info[:2] <= (3,14) else 1)" >nul 2>&1
if %ERRORLEVEL%==0 goto VENV_READY
echo  Mojooda .venv Python 3.12-3.14 ka nahi hai - dobara banega.

:FIND_PYTHON
set PYCMD=
for %%V in (3.14 3.13 3.12) do call :TRY_PY %%V
if defined PYCMD goto PY_OK
REM py launcher na ho to PATH wala python bhi chal sakta hai,
REM basharte version range mein ho.
python -c "import sys; sys.exit(0 if (3,12) <= sys.version_info[:2] <= (3,14) else 1)" >nul 2>&1
if %ERRORLEVEL%==0 set "PYCMD=python"
if defined PYCMD goto PY_OK
echo  Python 3.12-3.14 nahi mila. Python 3.14 install ho raha hai...
winget install Python.Python.3.14 -e --silent --accept-source-agreements --accept-package-agreements
REM winget failure par negative HRESULT deta hai - "if errorlevel 1"
REM use success samajh leta tha. Hamesha ==0 check karo (lane9 F3).
if %ERRORLEVEL%==0 goto PY_INSTALLED
echo  ERROR: Python install nahi hua (winget code %ERRORLEVEL%).
echo  https://www.python.org/downloads/ se Python 3.14 manually
echo  install karein, phir setup.bat dobara chalayein.
pause
exit /b 1

:PY_INSTALLED
echo  Python install ho gaya. Setup DOBARA chalayein.
echo  (Setup abhi complete NAHI hua - ye sirf Python install tha.)
pause
exit /b 2

:PY_OK
%PYCMD% --version

echo.
echo  [2/6] Virtual environment bana rahe hain...
if not exist ".venv" goto MAKE_VENV
rmdir /s /q ".venv"
if not exist ".venv" goto MAKE_VENV
echo  ERROR: Purana .venv delete nahi hua - koi file lock hai.
echo  Dashboard/profiles band karke, .venv folder manually delete
echo  karke setup dobara chalayein.
pause
exit /b 1

:MAKE_VENV
%PYCMD% -m venv .venv
if %ERRORLEVEL%==0 goto VENV_READY
echo  ERROR: Virtual environment nahi bana.
pause
exit /b 1

:VENV_READY
call .venv\Scripts\activate.bat
if %ERRORLEVEL%==0 goto VENV_ACTIVE
echo  ERROR: .venv activate nahi hua. .venv folder delete karke setup dobara chalayein.
pause
exit /b 1

:VENV_ACTIVE
python --version
echo.
echo  [3/6] Dependencies install ho rahi hain (thoda time lagega)...
python -m pip install --upgrade pip -q
if errorlevel 1 echo  WARNING: pip upgrade fail hua - mojooda pip se aage barh rahe hain.
pip install -r requirements.txt -q
if %ERRORLEVEL%==0 goto DEPS_OK
echo  ERROR: pip install fail hua. Internet check karke dobara chalayein.
pause
exit /b 1

:DEPS_OK
python -m pip check
if %ERRORLEVEL%==0 goto DEPS_VERIFIED
echo  ERROR: pip check fail - packages aapas mein match nahi karte.
pause
exit /b 1

:DEPS_VERIFIED
python pc\check_deps.py
if %ERRORLEVEL%==0 goto BROWSERS
echo  ERROR: Installed packages requirements.txt ke pins se match
echo  nahi karte (upar list hai). Setup dobara chalayein.
pause
exit /b 1

:BROWSERS
echo.
echo  [4/6] Browsers download ho rahe hain (Camoufox + Chromium)...
python setup_browser.py
if %ERRORLEVEL%==0 goto CAMOUFOX_OK
echo  ERROR: Camoufox browser download fail hua. Internet check karein.
set FAIL=1

:CAMOUFOX_OK
echo  Fingerprint model download ho raha hai...
python -c "import sys; sys.path.insert(0, 'vendor'); from camoufox.fpgen_model import ensure_fpgen_model; ensure_fpgen_model(); print('fpgen model ready.')"
if %ERRORLEVEL%==0 goto FPGEN_OK
echo  ERROR: Fingerprint model download fail hua. Internet check karein.
set FAIL=1

:FPGEN_OK
echo.
echo  [5/6] GeoIP database (IP se timezone/location/language)...
REM Dono GeoIP downloads alag alag check karo - pehle wala fail ho
REM aur doosra kamyab, to bhi ADHOORA kehna hai (lane9 F4).
python bin\download_geolite2.py
if %ERRORLEVEL%==0 goto GEOLITE_OK
echo  ERROR: GeoLite2 database download fail hua.
set FAIL=1

:GEOLITE_OK
REM Camoufox GeoIP AIO database bhi setup mein hi download karo -
REM warna pehli profile launch par ~54MB download launch ko rok deta hai.
python -c "import sys; sys.path.insert(0, 'vendor'); from camoufox.geolocation import download_mmdb; download_mmdb(progress_callback=lambda *a, **k: None); print('Camoufox GeoIP database ready.')"
if %ERRORLEVEL%==0 goto GEO_OK
echo  ERROR: Camoufox GeoIP database download fail hua - "Based on IP"
echo  mode tab tak kaam nahi karega jab tak ye download na ho.
set FAIL=1

:GEO_OK
REM --- Patchright Chromium (Node chahiye driver ke liye) ---
where node >nul 2>&1
if %ERRORLEVEL%==0 goto NODE_OK
echo  Node.js nahi mila. Install ho raha hai...
winget install OpenJS.NodeJS.LTS -e --silent --accept-source-agreements --accept-package-agreements
if %ERRORLEVEL%==0 goto NODE_INSTALLED
echo  ERROR: Node.js install fail hua (winget code %ERRORLEVEL%) -
echo  Chromium download nahi hoga.
set FAIL=1
goto CHROMIUM_DONE

:NODE_INSTALLED
REM Naya install is window ke PATH mein khud nahi aata - aam
REM install jagah khud add karke dobara check karo.
set "PATH=%PATH%;%ProgramFiles%\nodejs"
where node >nul 2>&1
if %ERRORLEVEL%==0 goto NODE_OK
echo  ERROR: Node.js install ho gaya lekin is window mein nahi mil
echo  raha. Setup DOBARA chalayein - baqi steps ho jayenge.
set FAIL=1
goto CHROMIUM_DONE

:NODE_OK
set "PYTHONPATH=%CD%\vendor"
set "PLAYWRIGHT_NODEJS_PATH=node"
python -m patchright install chromium
if %ERRORLEVEL%==0 goto CHROMIUM_DONE
echo  ERROR: Chromium download fail hua. Baad mein dobara try karein:
echo    cd /d "%CD%"
echo    set "PYTHONPATH=%CD%\vendor" ^&^& .venv\Scripts\python -m patchright install chromium
set FAIL=1

:CHROMIUM_DONE
echo.
if "!FAIL!"=="0" goto SETUP_COMPLETE
echo  [6/6] Setup ADHOORA hai - upar ERROR wale steps fail hue.
echo  Internet check karke pc\setup.bat DOBARA chalayein.
echo  (Jo download ho gaya hai woh dobara nahi hoga.)
echo.
pause
exit /b 1

:SETUP_COMPLETE
echo  [6/6] Setup complete!
echo.
echo  ============================================================
echo   Chalane ke liye:  pc\run.bat
echo   Dashboard:        http://127.0.0.1:8765
echo   Pehli dafa login: admin user auto-banega, password console
echo   pe print hoga (run.bat chalane par).
echo  ============================================================
echo.
pause
exit /b 0

:TRY_PY
if defined PYCMD exit /b 0
py -%1 --version >nul 2>&1
if %ERRORLEVEL%==0 set "PYCMD=py -%1"
exit /b 0
