# PARHO MUJHE — Anti-Detect Browser (Windows Guide)

## Pehli dafa (one-time setup)

Repo **private** hai — bina GitHub login ke download nahi hoga
(purani ZIP wali command is liye fail hoti thi). Do tareeqay hain:

### Tareeqa A — Git se (recommended, update bhi 1-click hoga)

1. Git install karo: https://git-scm.com/download/win (default options)
2. **PowerShell** kholo (Start menu → "PowerShell") aur ye chalao:

```powershell
cd $env:USERPROFILE
git clone https://github.com/gta6mapx/antidetect-browser-backup.git
cd antidetect-browser-backup\pc
.\setup.bat
```

`git clone` par browser mein GitHub login khulega — login karo aur
Authorize dabao. Bas 1 dafa karna hai.

### Tareeqa B — ZIP se

Agar ZIP file bheji gayi hai to usay extract karo, extract hue folder
ke andar `pc` folder kholo aur `setup.bat` pe double-click karo.
(Folder ka naam ZIP ke hisaab se hoga — koi fixed naam assume mat karo.)
ZIP install par baad mein `pc\update.bat` pehli dafa usay khud git
install mein badal dega (GitHub login ke sath).

Setup ye karega:
1. Python 3.12–3.14 check/install (jo range mein ho wahi chalega; na ho to setup khud 3.14 install kar dega)
2. Saari libraries install
3. **Camoufox browser** download (~1GB)
4. **Chromium** download (Patchright engine ke liye)
5. **GeoIP database** download (IP se timezone/location ke liye)

Time: internet speed pe depend, 10–30 min lag sakte hain pehli dafa.
Agar aakhir mein "Setup ADHOORA hai" aye to internet check karke
`setup.bat` dobara chalao — jo download ho gaya woh dobara nahi hoga.
Sirf "Setup complete!" aye to setup mukammal hai.

## Roz chalana

Project folder ke `pc\run.bat` pe **double-click** karo.
Browser mein kholo: **http://127.0.0.1:8765**

Pehli dafa ek **admin login** banega — username/password black window mein print hoga. Usay kahin likh lo.

## Update karna (1 click!)

Jab bhi main naya code dun: `pc\update.bat` pe **double-click** karo.
Khud download karega, khud apply karega. Tumhara data (profiles, logins, settings) **mehfooz** rahega — sirf code update hoga.
Update se pehle dashboard aur saare profile browsers band kar do —
chal rahe hon to update khud refuse kar dega (ye hifazat hai, bug nahi).
Purane version par wapas jana ho to `pc\rollback.bat` chalao.

## Testing checklist

1. **Naya profile banao** → Launch → Gmail login karo → browser band karo → dobara Launch → login **barkarar** hona chahiye
2. **2–3 profiles** alag alag banao, har ek mein alag site kholo
3. **Pixelscan / CreepJS / BrowserLeaks** kholo — score check karo
4. **Proxy lagao** (real residential) → IP location vs timezone vs language match hona chahiye
5. **Sync test:** 2 profiles select → Sync session → ek mein type karo, doosre mein mirror hona chahiye
6. **Warm-up:** kisi profile pe "Warm up" dabao

## Masla aye to

- Python version: `py --version` → 3.12, 3.13 ya 3.14, teeno chalte hain (na ho to setup.bat khud install kar deta hai)
- "SETUP/UPDATE/ROLLBACK REFUSED": dashboard ya profile browser chal raha hai — pehle band karo, phir dobara chalao (ye hifazat hai, bug nahi)
- Port busy: koi purani run.bat window band karo
- Chromium fail: Node.js install karo (https://nodejs.org), phir setup.bat dobara
- "Setup ADHOORA" / "COMPLETE nahi": upar wala ERROR parho, internet check karke wahi file dobara chalao
- GeoIP location purana/ghalat lage to: dashboard band karke `data\GeoLite2-City.mmdb` file delete karo, phir setup.bat chalao — nayi database download ho jayegi (setup mojooda sahi file ko khud refresh nahi karta)
- Baqi: mujhe screenshot bhejo
