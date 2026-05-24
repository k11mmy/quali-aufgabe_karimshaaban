@echo off
setlocal enabledelayedexpansion

echo ========================================
echo SBOM Quality Score Analysis
echo Comparing Original vs Enriched SBOMs
echo ========================================
echo.

REM Check if sbomqs is installed
where sbomqs >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] sbomqs is not installed
    pause
    exit /b 1
)
echo [OK] sbomqs found
echo.

REM Define repositories
set REPOS=axios django express flask next.js requests rich ripgrep serde tokio

REM Initialize score arrays
for %%r in (%REPOS%) do (
    set "orig_%%r_scores="
    set "enrich_%%r_scores="
)

echo ========================================
echo PHASE 1: Scoring Original SBOMs
echo ========================================
echo.

set /a COUNT=0
for %%f in (sboms\*.json) do (
    set /a COUNT+=1
    set "FILENAME=%%~nxf"
    
    REM Skip next.js-trivy-spdx.json
    if /i "!FILENAME!"=="next.js-trivy-spdx.json" (
        echo [!COUNT!/40] Skipping: !FILENAME! ^(empty file^)
        echo.
    ) else (
        echo [!COUNT!/40] Scoring: !FILENAME!
        
        REM Run sbomqs score and capture output to temp file
        sbomqs score "%%f" > temp_score.txt 2>&1
        
        REM Extract score from temp file
        for /f "tokens=2 delims=:" %%s in ('findstr /C:"Score:" temp_score.txt 2^>nul') do (
            set "SCORE=%%s"
            REM Remove spaces and decimal point for integer math
            set "SCORE=!SCORE: =!"
            
            REM Convert score like "7.2" to "72" for integer math
            for /f "tokens=1,2 delims=." %%a in ("!SCORE!") do (
                set "SCORE_INT=%%a%%b"
                REM Pad single digit decimals (e.g., 7.2 -> 72, 10.0 -> 100)
                if "%%b"=="" set "SCORE_INT=%%a0"
                if "%%b" NEQ "" if "%%b" LSS "10" set "SCORE_INT=%%a%%b"
            )
            
            echo   Score: !SCORE!
            
            REM Determine which repo this belongs to
            for %%r in (%REPOS%) do (
                echo !FILENAME! | findstr /B /C:"%%r-" >nul
                if !errorlevel! equ 0 (
                    if defined orig_%%r_scores (
                        set "orig_%%r_scores=!orig_%%r_scores! !SCORE_INT!"
                    ) else (
                        set "orig_%%r_scores=!SCORE_INT!"
                    )
                )
            )
        )
        echo.
    )
)

del temp_score.txt 2>nul

echo ========================================
echo PHASE 2: Scoring Enriched SBOMs
echo ========================================
echo.

set /a COUNT=0
for %%f in (enriched_sboms\*.json) do (
    set /a COUNT+=1
    set "FILENAME=%%~nxf"
    
    REM Skip next.js-trivy-spdx.json
    if /i "!FILENAME!"=="next.js-trivy-spdx.json" (
        echo [!COUNT!/40] Skipping: !FILENAME! ^(empty file^)
        echo.
    ) else (
        echo [!COUNT!/40] Scoring: !FILENAME!
        
        REM Run sbomqs score and capture output to temp file
        sbomqs score "%%f" > temp_score.txt 2>&1
        
        REM Extract score from temp file
        for /f "tokens=2 delims=:" %%s in ('findstr /C:"Score:" temp_score.txt 2^>nul') do (
            set "SCORE=%%s"
            REM Remove spaces
            set "SCORE=!SCORE: =!"
            
            REM Convert score to integer (multiply by 10)
            for /f "tokens=1,2 delims=." %%a in ("!SCORE!") do (
                set "SCORE_INT=%%a%%b"
                if "%%b"=="" set "SCORE_INT=%%a0"
                if "%%b" NEQ "" if "%%b" LSS "10" set "SCORE_INT=%%a%%b"
            )
            
            echo   Score: !SCORE!
            
            REM Determine which repo this belongs to
            for %%r in (%REPOS%) do (
                echo !FILENAME! | findstr /B /C:"%%r-" >nul
                if !errorlevel! equ 0 (
                    if defined enrich_%%r_scores (
                        set "enrich_%%r_scores=!enrich_%%r_scores! !SCORE_INT!"
                    ) else (
                        set "enrich_%%r_scores=!SCORE_INT!"
                    )
                )
            )
        )
        echo.
    )
)

del temp_score.txt 2>nul

echo ========================================
echo RESULTS: Quality Score Comparison
echo ========================================
echo.
echo Repository       ^| Original Avg ^| Enriched Avg ^| Improvement ^| SBOMs
echo ---------------------------------------------------------------------------

REM Calculate and display averages for each repo
set /a TOTAL_ORIG_SUM=0
set /a TOTAL_ENRICH_SUM=0
set /a REPO_COUNT=0

for %%r in (%REPOS%) do (
    set "ORIG_SCORES=!orig_%%r_scores!"
    set "ENRICH_SCORES=!enrich_%%r_scores!"
    
    set /a ORIG_SUM=0
    set /a ORIG_COUNT=0
    set /a ENRICH_SUM=0
    set /a ENRICH_COUNT=0
    
    REM Calculate original average
    if defined ORIG_SCORES (
        for %%s in (!ORIG_SCORES!) do (
            set /a ORIG_SUM+=%%s
            set /a ORIG_COUNT+=1
        )
    )
    
    REM Calculate enriched average
    if defined ENRICH_SCORES (
        for %%s in (!ENRICH_SCORES!) do (
            set /a ENRICH_SUM+=%%s
            set /a ENRICH_COUNT+=1
        )
    )
    
    REM Calculate averages (scores are multiplied by 10, so divide by count only)
    if !ORIG_COUNT! GTR 0 (
        set /a ORIG_AVG=!ORIG_SUM! / !ORIG_COUNT!
    ) else (
        set /a ORIG_AVG=0
    )
    
    if !ENRICH_COUNT! GTR 0 (
        set /a ENRICH_AVG=!ENRICH_SUM! / !ENRICH_COUNT!
    ) else (
        set /a ENRICH_AVG=0
    )
    
    set /a IMPROVEMENT=!ENRICH_AVG! - !ORIG_AVG!
    
    REM Convert back to decimal format for display
    set /a ORIG_WHOLE=!ORIG_AVG! / 10
    set /a ORIG_DEC=!ORIG_AVG! %% 10
    set /a ENRICH_WHOLE=!ENRICH_AVG! / 10
    set /a ENRICH_DEC=!ENRICH_AVG! %% 10
    set /a IMP_WHOLE=!IMPROVEMENT! / 10
    set /a IMP_DEC=!IMPROVEMENT! %% 10
    
    REM Handle negative improvement
    if !IMPROVEMENT! LSS 0 (
        set /a IMP_WHOLE=!IMPROVEMENT! / 10
        set /a IMP_DEC=-!IMPROVEMENT! %% 10
        set "IMP_SIGN=-"
    ) else (
        set "IMP_SIGN=+"
    )
    
    REM Format repository name with padding
    set "REPO_NAME=%%r                "
    set "REPO_NAME=!REPO_NAME:~0,16!"
    
    echo !REPO_NAME! ^|     !ORIG_WHOLE!.!ORIG_DEC!     ^|     !ENRICH_WHOLE!.!ENRICH_DEC!      ^|    !IMP_SIGN!!IMP_WHOLE!.!IMP_DEC!      ^| !ORIG_COUNT!/!ENRICH_COUNT!
    
    REM Add to totals for overall statistics
    if !ORIG_COUNT! GTR 0 (
        set /a TOTAL_ORIG_SUM+=!ORIG_AVG!
        set /a TOTAL_ENRICH_SUM+=!ENRICH_AVG!
        set /a REPO_COUNT+=1
    )
)

echo ---------------------------------------------------------------------------
echo.

REM Calculate overall statistics
if !REPO_COUNT! GTR 0 (
    set /a OVERALL_ORIG=!TOTAL_ORIG_SUM! / !REPO_COUNT!
    set /a OVERALL_ENRICH=!TOTAL_ENRICH_SUM! / !REPO_COUNT!
    set /a OVERALL_IMP=!OVERALL_ENRICH! - !OVERALL_ORIG!
    
    REM Convert to decimal
    set /a OVERALL_ORIG_WHOLE=!OVERALL_ORIG! / 10
    set /a OVERALL_ORIG_DEC=!OVERALL_ORIG! %% 10
    set /a OVERALL_ENRICH_WHOLE=!OVERALL_ENRICH! / 10
    set /a OVERALL_ENRICH_DEC=!OVERALL_ENRICH! %% 10
    set /a OVERALL_IMP_WHOLE=!OVERALL_IMP! / 10
    set /a OVERALL_IMP_DEC=!OVERALL_IMP! %% 10
    
    if !OVERALL_IMP! LSS 0 (
        set /a OVERALL_IMP_WHOLE=!OVERALL_IMP! / 10
        set /a OVERALL_IMP_DEC=-!OVERALL_IMP! %% 10
        set "OVERALL_IMP_SIGN=-"
    ) else (
        set "OVERALL_IMP_SIGN=+"
    )
) else (
    set OVERALL_ORIG_WHOLE=0
    set OVERALL_ORIG_DEC=0
    set OVERALL_ENRICH_WHOLE=0
    set OVERALL_ENRICH_DEC=0
    set OVERALL_IMP_WHOLE=0
    set OVERALL_IMP_DEC=0
    set OVERALL_IMP_SIGN=
)

echo ========================================
echo OVERALL STATISTICS
echo ========================================
echo Average Original Score:  !OVERALL_ORIG_WHOLE!.!OVERALL_ORIG_DEC!
echo Average Enriched Score:  !OVERALL_ENRICH_WHOLE!.!OVERALL_ENRICH_DEC!
echo Average Improvement:     !OVERALL_IMP_SIGN!!OVERALL_IMP_WHOLE!.!OVERALL_IMP_DEC!
echo ========================================
echo.

pause
exit /b 0