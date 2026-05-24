
# Repository Structure

### `repos`
10 open-source repositories from different ecosystems (Node.js, Python, and Rust) used to generate SBOMs.

### `sboms`
40 SBOMs with all combinations of
- **Tools:** Trivy and Syft
- **Formats:** CycloneDX and SPDX (JSON)

### `enriched_sboms`
The same 40 SBOMs from `sboms` enriched using Parlay.

## Scripts

All scripts are AI-generated based on specifications with minor manual adjustments.

### Prerequisites
- Syft
- Trivy
- Parlay
- sbomqs
- jq
- Python 3.x


**Generation & Formatting**
- `generate_sboms.bat` → Generates all 40 SBOMs for all repositories
- `format_sboms.bat` → Formats the JSON output of generated SBOMs using jq for readability
- `format_esboms.bat` → Formats the JSON output of enriched SBOMs using jq for readability
- `enrich_sboms.bat` → Enriches all generated SBOMs using Parlay

**Format Comparison**
- `compare_formats.py` → Helper for `run_all_comparisons.py` to compare CycloneDX vs SPDX; can also be used standalone with two SBOMs as arguments
- `run_all_comparisons.py` → Compares all combinations of same repos and tools for differences between CycloneDX and SPDX

**Tool Comparison**
- `compare_tools.py` → Helper for `run_tool_comparisons.py` to compare Trivy vs Syft; can also be used standalone with two SBOMs as arguments
- `run_tool_comparisons.py` → Compares all combinations of same repos and standards for differences between Trivy and Syft

**Requirements & Scoring**
- `check_requirements.py` → Helper for `check_all_requirements.py`
- `check_all_requirements.py` → Evaluates if the requirements mentioned in section 2.5 are met by all generated SBOMs under certain metrics
- `score_comparison.bat` → Compares the average scores of the SBOMs and enriched SBOMs for each repo using sbomqs

---

**P.S**. Sorry for the `.bat` scripts. I hate Windows, but my Arch Linux was giving me trouble with the tools :)