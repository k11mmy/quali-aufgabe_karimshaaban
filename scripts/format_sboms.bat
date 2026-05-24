@echo off
echo ========================================
echo Formatting All SBOMs...
echo ========================================
echo.

for %%f in (sboms\*.json) do (
    echo Formatting: %%f
    jq . "%%f" > "%%f.tmp"
    move /y "%%f.tmp" "%%f" >nul
)

echo.
echo ========================================
echo All SBOMs Formatted Successfully!
echo ========================================
echo.
pause