@echo off
echo ========================================
echo Starting SBOM Generation
echo ========================================
echo.

REM List of all repositories
set repos=express axios next.js flask requests django rich ripgrep tokio serde

REM Loop through each repository
for %%r in (%repos%) do (
    echo.
    echo [Processing: %%r]
    echo ----------------------------------------
    
    REM Syft - CycloneDX format
    echo   - Generating Syft CycloneDX...
    syft repos\%%r -o cyclonedx-json > sboms\%%r-syft-cyclonedx.json
    
    REM Syft - SPDX format
    echo   - Generating Syft SPDX...
    syft repos\%%r -o spdx-json > sboms\%%r-syft-spdx.json
    
    REM Trivy - CycloneDX format
    echo   - Generating Trivy CycloneDX...
    trivy fs --format cyclonedx --output sboms\%%r-trivy-cyclonedx.json repos\%%r
    
    REM Trivy - SPDX format
    echo   - Generating Trivy SPDX...
    trivy fs --format spdx-json --output sboms\%%r-trivy-spdx.json repos\%%r
    
    echo   ✓ Completed %%r
)

echo.
echo ========================================
echo All 40 SBOMs Generated Successfully!
echo ========================================
echo.

REM Count the files
echo Counting generated SBOMs...
dir /b sboms\*.json | find /c /v ""

echo.
echo Check the sboms folder for all files!
echo.
pause