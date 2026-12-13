@echo off
REM ============================================================
REM Anti-Detect Browser - ROLLBACK to previous version (#18)
REM update.bat har update se pehle purana version .prev-sha.txt
REM mein save karta hai. Yeh file usi purane version par wapas
REM le jati hai. Tumhara data (profiles, settings) mehfooz rahega.
REM Phase 5 / E16: dashboard/profile browser chalte hue rollback
REM REFUSE hota hai, har step check hota hai, aur jis version se
REM wapas ja rahe ho woh .prev-sha.txt mein save ho jata hai
REM (rollback ka rollback bhi mumkin hai).
REM ============================================================
setlocal
cd /d "%~dp0\.."

netstat -ano | findstr /C:":8765 " | findstr /C:"LISTENING" >nul 2>&1
if errorlevel 1 goto DASHBOARD_NOT_RUNNING
echo.
echo  ============================================================
echo   ROLLBACK REFUSED: Dashboard ABHI CHAL RAHA HAI - port 8765 busy
echo  ============================================================
echo.
echo  Pehle dashboard band karo - us window mein Ctrl+C dabao -
echo  phir rollback chalao.
echo.
pause
exit /b 1

:DASHBOARD_NOT_RUNNING
tasklist /FI "IMAGENAME eq camoufox.exe" 2>nul | findstr /I /C:"camoufox.exe" >nul 2>&1
if errorlevel 1 goto NO_BROWSER_RUNNING
echo.
echo  ROLLBACK REFUSED: Camoufox profile browser ABHI CHAL RAHA HAI.
echo  Pehle saare profiles band karo, phir rollback chalao.
echo.
pause
exit /b 1

:NO_BROWSER_RUNNING
if exist ".prev-sha.txt" goto HAVE_PREV
echo.
echo  ERROR: .prev-sha.txt nahi mili - rollback ke liye koi
echo  purana version save nahi hai. Pehle pc\update.bat chalao,
echo  wohi purana version save karta hai.
pause
exit /b 1

:HAVE_PREV
set /p PREV_SHA=<.prev-sha.txt
REM Purani rollback.bat file mein trailing space likh deti thi;
REM SHA mein space hota hi nahi, is liye saare spaces hata do -
REM warna verify hamesha ghalat FAIL kehta tha.
set "PREV_SHA=%PREV_SHA: =%"
if "%PREV_SHA%"=="" goto NO_SHA
set CUR_SHA=
for /f %%H in ('git rev-parse HEAD 2^>nul') do set CUR_SHA=%%H
if "%CUR_SHA%"=="" goto NO_CUR
echo  Wapas ja raha hai version: %PREV_SHA%
echo  (Abhi wala version %CUR_SHA% save ho jayega, taake dobara
echo   rollback chalane se wapas isi par aa sako.)
echo  (Cancel karna hai to abhi Ctrl+C dabao)
pause
git reset --hard "%PREV_SHA%"
if %ERRORLEVEL%==0 goto RESET_OK
echo.
echo  ERROR: Rollback fail hua. Git check karo; version change nahi hua.
pause
exit /b 1

:NO_SHA
echo  ERROR: .prev-sha.txt khali hai - rollback mumkin nahi.
pause
exit /b 1

:NO_CUR
echo  ERROR: Current version parha nahi gaya (git HEAD fail).
echo  Rollback roka gaya taake wapas aane ka rasta na khoye.
pause
exit /b 1

:RESET_OK
set HEAD_SHA=
for /f %%H in ('git rev-parse HEAD 2^>nul') do set HEAD_SHA=%%H
if "%HEAD_SHA%"=="%PREV_SHA%" goto VERIFIED
echo.
echo  ERROR: Rollback verify nahi hua (HEAD %HEAD_SHA%).
pause
exit /b 1

:VERIFIED
REM Jis version se aaye ho use save karo: agli rollback wahi le jayegi.
REM Redirection pehle likha hai taake SHA ke baad trailing space
REM file mein NA jaye (purana bug: "echo %CUR_SHA% > file").
>.prev-sha.txt echo %CUR_SHA%
if exist ".venv\Scripts\activate.bat" goto VENV_OK
echo.
echo  ============================================================
echo   CODE ROLLBACK HO GAYA - lekin SETUP BAQI HAI, COMPLETE NAHI.
echo  ============================================================
echo  .venv nahi mila, is liye Python packages is version ke
echo  hisaab se install NAHI hue. Pehle pc\setup.bat chalao.
echo.
pause
exit /b 1

:VENV_OK
call .venv\Scripts\activate.bat
pip install -r requirements.txt -q
if %ERRORLEVEL%==0 goto PIP_OK
echo.
echo  ERROR: Python packages install fail hue. Code purana ho gaya
echo  hai lekin packages match nahi karte - pc\setup.bat chalao.
pause
exit /b 1

:PIP_OK
python -m pip check >nul 2>&1
if %ERRORLEVEL%==0 goto DONE
echo.
echo  ERROR: pip check fail - packages aapas mein match nahi karte.
echo  pc\setup.bat chalao. ROLLBACK COMPLETE nahi kaha ja sakta.
pause
exit /b 1

:DONE
for /f %%H in ('git rev-parse --short HEAD') do set SHORT_SHA=%%H
echo.
echo  ============================================================
echo   ROLLBACK COMPLETE! Build %SHORT_SHA% - ab pc\run.bat se chalao.
echo  ============================================================
echo.
pause
