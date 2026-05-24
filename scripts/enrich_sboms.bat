@echo off
setlocal enabledelayedexpansion

echo ========================================
echo SBOM Enrichment with Parlay
echo Using ecosyste.ms data
echo ========================================
echo.

REM Configuration
set "SBOM_DIR=%~dp0sboms"
set "ENRICHED_DIR=%~dp0enriched_sboms"

REM Check if parlay is installed
where parlay >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] parlay is not installed
    echo Please install parlay first
    pause
    exit /b 1
)

echo [OK] parlay found
echo.

REM Create enriched_sboms directory if it doesn't exist
if not exist "%ENRICHED_DIR%" (
    echo [INFO] Creating enriched_sboms directory...
    mkdir "%ENRICHED_DIR%"
    echo [OK] Directory created
) else (
    echo [INFO] enriched_sboms directory already exists
)
echo.

REM Check if sboms directory exists
if not exist "%SBOM_DIR%" (
    echo [ERROR] sboms directory not found at: %SBOM_DIR%
    pause
    exit /b 1
)

echo [INFO] Starting enrichment process...
echo [INFO] Source: %SBOM_DIR%
echo [INFO] Destination: %ENRICHED_DIR%
echo.

REM Counter for progress
set /a TOTAL=40
set /a COUNT=0
set /a SUCCESS=0
set /a FAILED=0

REM Process each SBOM file
for %%f in ("%SBOM_DIR%\*.json") do (
    set /a COUNT+=1
    set "FILENAME=%%~nxf"
    
    echo ========================================
    echo [!COUNT!/!TOTAL!] Processing: !FILENAME!
    echo ========================================
    
    REM Run parlay enrich command with stdout redirection
    parlay ecosystems enrich "%%f" > "%ENRICHED_DIR%\!FILENAME!" 2>nul
    
    if !errorlevel! equ 0 (
        if exist "%ENRICHED_DIR%\!FILENAME!" (
            echo [OK] Successfully enriched: !FILENAME!
            set /a SUCCESS+=1
        ) else (
            echo [ERROR] Failed to enrich: !FILENAME! - No output file created
            set /a FAILED+=1
        )
    ) else (
        echo [ERROR] Failed to enrich: !FILENAME! - Command failed
        set /a FAILED+=1
    )
    echo.
)

echo.
echo ========================================
echo Enrichment Complete!
echo ========================================
echo Total SBOMs processed: !COUNT!
echo Successfully enriched: !SUCCESS!
echo Failed: !FAILED!
echo.
echo Enriched SBOMs saved to: %ENRICHED_DIR%
echo ========================================
echo.

pause
exit /b 0