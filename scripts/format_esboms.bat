@echo off
chcp 65001 >nul
echo ========================================
echo Formatting All Enriched SBOMs...
echo ========================================
echo.

cd ..
cd enriched_sboms
for %%f in (*.json) do (
    echo Formatting: %%f
    jq --indent 2 . "%%f" > temp.json
    del "%%f"
    ren temp.json "%%f"
)
cd ..

echo.
echo ========================================
echo All Enriched SBOMs Formatted!
echo ========================================
echo.
pause