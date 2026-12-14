@echo off
REM ============================================================
REM Anti-Detect Browser - Windows Setup (one-time)
REM Ye script: Python 3.12 check -> venv -> deps -> browsers
REM             -> GeoIP database -> ready
REM Honesty rule: koi bhi zaroori step fail ho to aakhir mein
REM "Setup complete" NAHI print hota - "ADHOORA" print hota hai
REM aur exit code 1 hota hai. Dobara chalane se baqi steps ho
REM jate hain (jo ho gaya woh dobara download nahi hota).
REM ============================================================
setlocal EnableDelayedExpansion
cd /d "%~dp0\.."
set FAIL=0

echo.
echo  [1/6] Python 3.12 check kar rahe hain...
REM Sirf "koi Python hai" kafi nahi: pinned packages ke wheels
REM 3.12 ke hisaab se hain. 3.10 ya 3.14 default ho to venv ban
REM jata tha aur pip ajeeb error de kar fail hota tha.
py -3.12 --version >nul 2>&1
if not errorlevel 1 goto PY_OK
echo  Python 3.12 nahi mila. Install ho raha hai...
winget install Python.Python.3.12 -e --silent --accept-source-agreements --accept-package-agreements
if not errorlevel 1 goto PY_INSTALLED
echo  ERROR: Python 3.12 install nahi hua. https://www.python.org/downloads/ se 3.12 manually install karein.
pause
exit /b 1

:PY_INSTALLED
echo  Python 3.12 install ho gaya. Setup DOBARA chalayein.
echo  (Setup abhi complete NAHI hua - ye sirf Python install tha.)
pause
exit /b 0

:PY_OK
py -3.12 --version

echo.
echo  [2/6] Virtual environment bana rahe hain...
if not exist ".venv\Scripts\activate.bat" goto MAKE_VENV
REM Mojooda venv ghalat Python version ka ho to dobara banao -
REM warna packages usi ghalat version par install honge.
.venv\Scripts\python.exe -c "import sys; sys.exit(0 if sys.version_info[:2]==(3,12) else 1)" >nul 2>&1
if not errorlevel 1 goto VENV_READY
echo  Mojooda .venv Python 3.12 ka nahi hai - dobara bana rahe hain...
rmdir /s /q ".venv"

:MAKE_VENV
if exist ".venv" rmdir /s /q ".venv"
py -3.12 -m venv .venv
if not errorlevel 1 goto VENV_READY
echo  ERROR: Virtual environment nahi bana.
pause
exit /b 1

:VENV_READY
call .venv\Scripts\activate.bat
if not errorlevel 1 goto VENV_ACTIVE
echo  ERROR: .venv activate nahi hua. .venv folder delete karke setup dobara chalayein.
pause
exit /b 1

:VENV_ACTIVE
echo.
echo  [3/6] Dependencies install ho rahi hain (thoda time lagega)...
python -m pip install --upgrade pip -q
if errorlevel 1 echo  WARNING: pip upgrade fail hua - mojooda pip se aage barh rahe hain.
pip install -r requirements.txt -q
if not errorlevel 1 goto DEPS_OK
echo  ERROR: pip install fail hua. Internet check karke dobara chalayein.
pause
exit /b 1

:DEPS_OK
python -m pip check
if not errorlevel 1 goto BROWSERS
echo  ERROR: pip check fail - packages aapas mein match nahi karte.
pause
exit /b 1

:BROWSERS
echo.
echo  [4/6] Browsers download ho rahe hain (Camoufox + Chromium)...
python setup_browser.py
if not errorlevel 1 goto CAMOUFOX_OK
echo  ERROR: Camoufox browser download fail hua. Internet check karein.
set FAIL=1

:CAMOUFOX_OK
echo  Fingerprint model download ho raha hai...
python -c "import sys; sys.path.insert(0, 'vendor'); from camoufox.fpgen_model import ensure_fpgen_model; ensure_fpgen_model(); print('fpgen model ready.')"
if not errorlevel 1 goto FPGEN_OK
echo  ERROR: Fingerprint model download fail hua. Internet check karein.
set FAIL=1

:FPGEN_OK
echo.
echo  [5/6] GeoIP database (IP se timezone/location/language)...
python bin\download_geolite2.py
REM Camoufox GeoIP AIO database bhi setup mein hi download karo -
REM warna pehli profile launch par ~54MB download launch ko rok deta hai.
python -c "import sys; sys.path.insert(0, 'vendor'); from camoufox.geolocation import download_mmdb; download_mmdb(progress_callback=lambda *a, **k: None); print('Camoufox GeoIP database ready.')"
if not errorlevel 1 goto GEO_OK
echo  ERROR: GeoIP database download fail hua - "Based on IP"
echo  mode tab tak kaam nahi karega jab tak ye download na ho.
set FAIL=1

:GEO_OK
REM --- Patchright Chromium (Node chahiye driver ke liye) ---
where node >nul 2>&1
if not errorlevel 1 goto NODE_OK
echo  Node.js nahi mila. Install ho raha hai...
winget install OpenJS.NodeJS.LTS -e --silent --accept-source-agreements --accept-package-agreements
if not errorlevel 1 goto NODE_INSTALLED
echo  ERROR: Node.js install fail hua - Chromium download nahi hoga.
set FAIL=1
goto CHROMIUM_DONE

:NODE_INSTALLED
REM Naya install is window ke PATH mein khud nahi aata - aam
REM install jagah khud add karke dobara check karo.
set "PATH=%PATH%;%ProgramFiles%\nodejs"
where node >nul 2>&1
if not errorlevel 1 goto NODE_OK
echo  ERROR: Node.js install ho gaya lekin is window mein nahi mil
echo  raha. Setup DOBARA chalayein - baqi steps ho jayenge.
set FAIL=1
goto CHROMIUM_DONE

:NODE_OK
set "PYTHONPATH=%CD%\vendor"
set "PLAYWRIGHT_NODEJS_PATH=node"
python -m patchright install chromium
if not errorlevel 1 goto CHROMIUM_DONE
echo  ERROR: Chromium download fail hua. Baad mein dobara try karein:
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
