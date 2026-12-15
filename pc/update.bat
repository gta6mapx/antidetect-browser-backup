@echo off
REM ============================================================
REM Anti-Detect Browser - ONE CLICK UPDATE (private repo via Git)
REM Pehli dafa: Git install + GitHub login (browser mein 1 click).
REM Uske baad hamesha: 1 click = auto update.
REM Tumhara data (.venv, profiles, settings) mehfooz rahega.
REM
REM Phase 5 / E16 honesty rules:
REM  - Dashboard ya profile browser chal raha ho to update REFUSE
REM    hota hai (purana process purana API + naya app.js = mixed
REM    version, yahi "fix nahi howa" ki jad thi). Pehle band karo.
REM  - Har step check hota hai; koi step fail ho to
REM    "UPDATE COMPLETE" kabhi print nahi hota. .venv na ho to bhi
REM    COMPLETE nahi - pehle pc\setup.bat chalana hoga.
REM  - .prev-sha.txt sirf successful fetch ke BAAD likha jata hai.
REM ============================================================
setlocal
set ALREADY_LATEST=0
cd /d "%~dp0\.."
set CONVERTED=0

REM Exact port match: ":8765 " (trailing space) taake 18765 / 87650
REM jaisi doosri ports ghalti se dashboard na samjhi jayen.
netstat -ano | findstr /C:":8765 " | findstr /C:"LISTENING" >nul 2>&1
if errorlevel 1 goto DASHBOARD_NOT_RUNNING
echo.
echo  ============================================================
echo   UPDATE REFUSED: Dashboard ABHI CHAL RAHA HAI - port 8765 busy
echo  ============================================================
echo.
echo  Pehle dashboard band karo - us window mein Ctrl+C dabao -
echo  phir update.bat dobara chalao. Chalte dashboard par update
echo  karne se purana code + nayi files mix ho jati hain aur fix
echo  nazar nahi aata.
echo.
pause
exit /b 1

:DASHBOARD_NOT_RUNNING
REM Profile browsers vendor/profile files lock karte hain; chalte
REM browser par git reset aadha fail ho sakta hai. Camoufox ke sath
REM Patchright Chromium bhi check karo (lane9 F6).
tasklist /FI "IMAGENAME eq camoufox.exe" 2>nul | findstr /I /C:"camoufox.exe" >nul 2>&1
if errorlevel 1 goto NO_CAMOUFOX_RUNNING
echo.
echo  UPDATE REFUSED: Camoufox profile browser ABHI CHAL RAHA HAI.
echo  Pehle saare profiles band karo (Chromium profiles bhi),
echo  phir update.bat dobara chalao.
echo.
pause
exit /b 1

:NO_CAMOUFOX_RUNNING
REM Patchright Chromium profiles chrome.exe chalate hain jo
REM %LOCALAPPDATA%\ms-playwright ke andar hota hai. Sirf wahi
REM chrome.exe roko - user ka apna Chrome false-positive nahi hona
REM chahiye, is liye path se scope kiya hai (lane9 F6).
powershell -NoProfile -Command "if (Get-Process chrome -ErrorAction SilentlyContinue | Where-Object { $_.Path -like '*\ms-playwright\*' -or $_.Path -like '*\chromium-*\chrome.exe' }) { exit 0 } else { exit 1 }" >nul 2>&1
if %ERRORLEVEL%==0 goto CHROME_RUNNING
goto NO_BROWSER_RUNNING

:CHROME_RUNNING
echo.
echo  UPDATE REFUSED: Chromium profile browser ABHI CHAL RAHA HAI.
echo  Pehle saare profiles band karo, phir update.bat dobara chalao.
echo.
pause
exit /b 1

:NO_BROWSER_RUNNING
where git >nul 2>&1
if %ERRORLEVEL%==0 goto GIT_OK
echo.
echo  Git install ho raha hai (sirf 1 dafa)...
winget install Git.Git -e --silent --accept-source-agreements --accept-package-agreements
if %ERRORLEVEL%==0 goto GIT_INSTALLED
echo.
echo  ERROR: Git install fail hua. Internet check karke dobara chalao.
pause
exit /b 1

:GIT_INSTALLED
echo.
echo  Git install ho gaya. Ab update.bat DOBARA chalao.
echo  (Update abhi NAHI hua - ye sirf Git install tha.)
pause
exit /b 2

:GIT_OK
if exist ".git" goto DO_PULL
goto DO_CONVERT

:DO_CONVERT
REM ZIP install ko git clone mein badlo, jagah par hi: untracked
REM data (.venv waghera) mehfooz, purani tracked files jo naye
REM version mein delete ho chuki hain woh saaf ho jati hain
REM (Copy-Item wala purana tareeqa stale modules chor deta tha).
set CONVERTED=1
echo.
echo  Pehli dafa setup: ab browser mein GitHub login khulega.
echo  Login karo aur Authorize dabao. Bas 1 dafa karna hai.
echo.
git init -q
if %ERRORLEVEL%==0 goto INIT_OK
echo  ERROR: git init fail hua.
pause
exit /b 1

:INIT_OK
REM Origin pehle se hai to usi ka URL verify karo - ghalat origin se
REM fetch/reset ghalat repo se code le aayega. Chup chaap ignore nahi.
git remote get-url origin >nul 2>&1
if errorlevel 1 goto ADD_ORIGIN
for /f "delims=" %%U in ('git remote get-url origin') do set ORIGIN_URL=%%U
if "%ORIGIN_URL%"=="https://github.com/gta6mapx/antidetect-browser-backup.git" goto ORIGIN_OK
echo.
echo  ERROR: 'origin' kisi aur repo par hai: %ORIGIN_URL%
echo  Update roka gaya. Sahi repo:
echo    https://github.com/gta6mapx/antidetect-browser-backup.git
pause
exit /b 1

:ADD_ORIGIN
git remote add origin https://github.com/gta6mapx/antidetect-browser-backup.git
if %ERRORLEVEL%==0 goto ORIGIN_OK
echo  ERROR: git remote add fail hua.
pause
exit /b 1

:ORIGIN_OK
git fetch origin
if %ERRORLEVEL%==0 goto CONVERT_FETCH_OK
echo.
echo  ERROR: Download fail hua. Internet / GitHub login check karo.
echo  (Folder ab git se juda hai; dobara update.bat chalane se
echo   wahi se aage barhega, data mehfooz hai.)
pause
exit /b 1

:CONVERT_FETCH_OK
git reset --hard origin/main
if %ERRORLEVEL%==0 goto VERIFY_HEAD
echo.
echo  ERROR: Naya code apply nahi hua (git reset fail).
pause
exit /b 1

:DO_PULL
REM Existing clone par bhi origin verify karo, sirf conversion par
REM nahi - ghalat origin se fetch/reset ghalat repo ka code le
REM aayega (lane9 F10).
git remote get-url origin >nul 2>&1
if %ERRORLEVEL%==0 goto PULL_ORIGIN_EXISTS
echo.
echo  ERROR: Is folder ke git mein 'origin' remote nahi hai.
echo  Update roka gaya - screenshot bhejo.
pause
exit /b 1

:PULL_ORIGIN_EXISTS
for /f "delims=" %%U in ('git remote get-url origin') do set ORIGIN_URL=%%U
if "%ORIGIN_URL%"=="https://github.com/gta6mapx/antidetect-browser-backup.git" goto PULL_ORIGIN_OK
echo.
echo  ERROR: 'origin' kisi aur repo par hai: %ORIGIN_URL%
echo  Update roka gaya. Sahi repo:
echo    https://github.com/gta6mapx/antidetect-browser-backup.git
pause
exit /b 1

:PULL_ORIGIN_OK
REM Local edits / untracked files jo naye tracked path se takrayen
REM git reset --hard mein chup chaap khatam ho sakti hain - pehle
REM dikhao, phir user ki marzi se aage barho. git status fail ho
REM to "clean" assume mat karo - roko (lane9 F10).
git status --porcelain >nul 2>&1
if %ERRORLEVEL%==0 goto STATUS_OK
echo.
echo  ERROR: git status fail hua - folder ki halat verify nahi hui.
echo  Update roka gaya. Screenshot bhejo.
pause
exit /b 1

:STATUS_OK
set DIRTY=0
for /f "delims=" %%S in ('git status --porcelain 2^>nul') do set DIRTY=1
if "%DIRTY%"=="0" goto CLEAN_TREE
echo.
echo  WARNING: Is folder mein local changes / extra files hain:
git status --short
echo.
echo  Update in tracked files ke local edits khatam kar dega, aur
echo  koi extra file naye version ki file se takrayi to woh bhi
echo  overwrite ho jayegi. Zaroori file hai to pehle kahin aur
echo  copy kar lo. Rukna hai to abhi Ctrl+C dabao.
pause

:CLEAN_TREE
echo  Update download ho raha hai...
git fetch origin
if %ERRORLEVEL%==0 goto FETCH_OK
echo  ERROR: Update download fail hua. Internet check karo.
echo  Kuch change nahi hua; purana version waisa hi hai.
pause
exit /b 1

:FETCH_OK
REM Adhoori ZIP-to-git conversion: .git hai lekin HEAD nahi (pehli
REM dafa fetch fail hua tha). Use conversion ki tarah treat karo,
REM warna har run yahin atak jata tha (lane9 F5).
git rev-parse HEAD >nul 2>&1
if %ERRORLEVEL%==0 goto HAVE_HEAD
echo  Pehla git setup adhoora tha - wahi se aage barh rahe hain...
set CONVERTED=1
goto CONVERT_FETCH_OK

:HAVE_HEAD
REM Already latest ho to .prev-sha.txt overwrite MAT karo - warna
REM rollback usi version par "wapas" ja kar COMPLETE keh deta tha
REM (lane9 F8). Packages phir bhi check/install honge.
set HEAD_SHA=
set REMOTE_SHA=
for /f %%H in ('git rev-parse HEAD 2^>nul') do set HEAD_SHA=%%H
for /f %%H in ('git rev-parse origin/main 2^>nul') do set REMOTE_SHA=%%H
if "%HEAD_SHA%"=="" goto PREV_SAVE
if not "%HEAD_SHA%"=="%REMOTE_SHA%" goto PREV_SAVE
echo  Code already latest hai (%HEAD_SHA%). Rollback point purana
echo  wala hi rahega. Sirf packages check ho rahe hain...
set ALREADY_LATEST=1
goto HEAD_OK

:PREV_SAVE
REM Rollback point sirf ab likho: fetch kamyab hai, reset hone
REM wala hai. Pehle likhne se failed fetch par rollback "current
REM version par wapas" ko success keh deta tha.
git rev-parse HEAD > .prev-sha.txt 2>nul
if %ERRORLEVEL%==0 goto PREV_SAVED
echo  ERROR: Rollback point save nahi hua; update roka gaya.
pause
exit /b 1

:PREV_SAVED
git reset --hard origin/main
if %ERRORLEVEL%==0 goto VERIFY_HEAD
echo.
echo  ERROR: Naya code apply nahi hua (git reset fail).
echo  pc\rollback.bat se purane version par wapas ja sakte ho.
pause
exit /b 1

:VERIFY_HEAD
set HEAD_SHA=
set REMOTE_SHA=
for /f %%H in ('git rev-parse HEAD 2^>nul') do set HEAD_SHA=%%H
for /f %%H in ('git rev-parse origin/main 2^>nul') do set REMOTE_SHA=%%H
if "%HEAD_SHA%"=="" goto VERIFY_FAILED
if "%REMOTE_SHA%"=="" goto VERIFY_FAILED
if "%HEAD_SHA%"=="%REMOTE_SHA%" goto HEAD_OK
goto VERIFY_FAILED

:VERIFY_FAILED
echo.
echo  ERROR: Version verify nahi hua (HEAD %HEAD_SHA% vs origin/main %REMOTE_SHA%).
echo  Update mukammal NAHI hua. pc\rollback.bat chalao ya dobara try karo.
pause
exit /b 1

:HEAD_OK
if exist ".venv\Scripts\activate.bat" goto VENV_OK
echo.
echo  ============================================================
echo   CODE UPDATE HO GAYA - lekin SETUP BAQI HAI, COMPLETE NAHI.
echo  ============================================================
echo  .venv nahi mila, is liye Python packages install NAHI hue.
echo  Pehle pc\setup.bat chalao, phir pc\run.bat.
echo.
pause
exit /b 1

:VENV_OK
REM venv ka Python range se bahar ho to pip ajeeb error dega -
REM pehle saaf batao (lane9 F2).
.venv\Scripts\python.exe -c "import sys; sys.exit(0 if (3,12) <= sys.version_info[:2] <= (3,14) else 1)" >nul 2>&1
if %ERRORLEVEL%==0 goto VENV_VERSION_OK
echo.
echo  ERROR: .venv ka Python 3.12-3.14 range mein nahi hai.
echo  pc\setup.bat chalao - woh sahi venv bana dega.
echo  UPDATE COMPLETE nahi kaha ja sakta.
pause
exit /b 1

:VENV_VERSION_OK
call .venv\Scripts\activate.bat
pip install -r requirements.txt -q
if %ERRORLEVEL%==0 goto PIP_OK
echo.
echo  ERROR: Python packages install fail hue. Code naya hai lekin
echo  packages purane hain - dashboard start na ho to pc\setup.bat
echo  chalao. UPDATE COMPLETE nahi kaha ja sakta.
pause
exit /b 1

:PIP_OK
python -m pip check >nul 2>&1
if %ERRORLEVEL%==0 goto PIP_CHECK_OK
echo.
echo  ERROR: pip check fail - packages aapas mein match nahi karte.
echo  pc\setup.bat chalao. UPDATE COMPLETE nahi kaha ja sakta.
pause
exit /b 1

:PIP_CHECK_OK
python pc\check_deps.py
if %ERRORLEVEL%==0 goto DEPS_VERIFIED
echo.
echo  ERROR: Installed packages requirements.txt ke pins se match
echo  nahi karte (upar list hai). pc\setup.bat chalao.
echo  UPDATE COMPLETE nahi kaha ja sakta.
pause
exit /b 1

:DEPS_VERIFIED
python -m compileall -q src >nul 2>&1
if %ERRORLEVEL%==0 goto DONE
echo.
echo  ERROR: Naya code compile nahi hua - kuch adhoora download hua.
echo  pc\rollback.bat chalao ya update dobara try karo.
pause
exit /b 1

:DONE
for /f %%H in ('git rev-parse --short HEAD') do set SHORT_SHA=%%H
echo.
echo  ============================================================
echo   UPDATE COMPLETE! Build %SHORT_SHA% - ab pc\run.bat se chalao.
echo   (Browser binary launch par khud check/download hota hai.)
if "%ALREADY_LATEST%"=="1" echo   Note: code pehle se latest tha - sirf packages verify hue.
if "%CONVERTED%"=="1" echo   Note: ye pehla git update tha, is liye rollback point
if "%CONVERTED%"=="1" echo   abhi nahi hai - agle update se rollback mumkin hoga.
echo  ============================================================
echo.
pause
