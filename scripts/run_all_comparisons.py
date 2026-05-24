import json
from pathlib import Path
from compare_formats import analyze_cyclonedx, analyze_spdx, print_comparison

# Define all repositories and tools
repos = ['axios', 'django', 'express', 'flask', 'next.js', 'requests', 'rich', 'ripgrep', 'serde', 'tokio']
tools = ['syft', 'trivy']

def calculate_percentage(value, total):
    """Calculate percentage, handle division by zero"""
    if total == 0:
        return 0
    return round((value / total) * 100, 1)

def generate_summary(cdx, spdx, repo_name, tool_name):
    """Generate a concise summary of key differences"""
    summary = []
    
    # Component count difference
    comp_diff = cdx['total_components'] - spdx['total_components']
    if comp_diff != 0:
        summary.append(f"  • Component count differs by {abs(comp_diff)} ({cdx['total_components']} vs {spdx['total_components']})")
    else:
        summary.append(f"  • Same component count: {cdx['total_components']}")
    
    # PURL coverage
    cdx_purl_pct = calculate_percentage(cdx['with_purl'], cdx['total_components'])
    spdx_purl_pct = calculate_percentage(spdx['with_purl'], spdx['total_components'])
    if cdx_purl_pct != spdx_purl_pct:
        summary.append(f"  • PURL coverage: CycloneDX {cdx_purl_pct}% vs SPDX {spdx_purl_pct}%")
    
    # Hash/Checksum coverage
    cdx_hash_pct = calculate_percentage(cdx['with_hashes'], cdx['total_components'])
    spdx_hash_pct = calculate_percentage(spdx['with_checksums'], spdx['total_components'])
    if abs(cdx_hash_pct - spdx_hash_pct) > 5:  # Only report if difference > 5%
        summary.append(f"  • Hash coverage: CycloneDX {cdx_hash_pct}% vs SPDX {spdx_hash_pct}%")
    
    # License coverage
    cdx_lic_pct = calculate_percentage(cdx['with_licenses'], cdx['total_components'])
    spdx_lic_pct = calculate_percentage(spdx['with_licenses'], spdx['total_components'])
    if abs(cdx_lic_pct - spdx_lic_pct) > 5:
        summary.append(f"  • License coverage: CycloneDX {cdx_lic_pct}% vs SPDX {spdx_lic_pct}%")
    
    # Dependency graph
    if cdx['has_dependency_graph'] != spdx['has_dependency_graph']:
        cdx_dep = "present" if cdx['has_dependency_graph'] else "absent"
        spdx_dep = "present" if spdx['has_dependency_graph'] else "absent"
        summary.append(f"  • Dependency graph: CycloneDX {cdx_dep}, SPDX {spdx_dep}")
    
    # Vulnerability data (CycloneDX specific)
    if cdx['has_vulnerabilities']:
        summary.append(f"  • CycloneDX includes {cdx['vulnerability_count']} vulnerabilities (SPDX has none)")
    
    # CPE coverage
    cdx_cpe_pct = calculate_percentage(cdx['with_cpe'], cdx['total_components'])
    spdx_cpe_pct = calculate_percentage(spdx['with_cpe'], spdx['total_components'])
    if abs(cdx_cpe_pct - spdx_cpe_pct) > 5:
        summary.append(f"  • CPE coverage: CycloneDX {cdx_cpe_pct}% vs SPDX {spdx_cpe_pct}%")
    
    return summary

def main():
    """Run comparisons for all repos and tools"""
    
    all_summaries = []
    
    for repo in repos:
        for tool in tools:
            # Construct file names
            cdx_file = f"{repo}-{tool}-cyclonedx.json"
            spdx_file = f"{repo}-{tool}-spdx.json"
            
            # Check if files exist
            if not Path(cdx_file).exists() or not Path(spdx_file).exists():
                print(f"⚠️  Skipping {repo}-{tool}: Files not found")
                continue
            
            try:
                # Analyze both formats
                cdx = analyze_cyclonedx(cdx_file)
                spdx = analyze_spdx(spdx_file)
                
                # Print detailed comparison
                print_comparison(cdx, spdx, repo, tool)
                
                # Generate and print summary
                summary = generate_summary(cdx, spdx, repo, tool)
                print(f"\n📊 SUMMARY for {repo} ({tool}):")
                for line in summary:
                    print(line)
                
                # Store for final overview
                all_summaries.append({
                    'repo': repo,
                    'tool': tool,
                    'cdx': cdx,
                    'spdx': spdx,
                    'summary': summary
                })
                
                print("\n" + "="*80 + "\n")
                
            except Exception as e:
                print(f"❌ Error processing {repo}-{tool}: {str(e)}")
                continue
    
    # Print final overview
    print_final_overview(all_summaries)

def print_final_overview(summaries):
    """Print a final overview table of all comparisons"""
    
    print("\n" + "="*100)
    print("FINAL OVERVIEW: CycloneDX vs SPDX Across All Repositories")
    print("="*100 + "\n")
    
    # Create summary table
    print(f"{'Repository':<12} {'Tool':<8} {'Format':<12} {'Components':<12} {'PURL %':<10} {'Hash %':<10} {'License %':<12} {'Dep Graph':<10}")
    print("-" * 100)
    
    for item in summaries:
        repo = item['repo']
        tool = item['tool']
        cdx = item['cdx']
        spdx = item['spdx']
        
        # CycloneDX row
        cdx_purl_pct = calculate_percentage(cdx['with_purl'], cdx['total_components'])
        cdx_hash_pct = calculate_percentage(cdx['with_hashes'], cdx['total_components'])
        cdx_lic_pct = calculate_percentage(cdx['with_licenses'], cdx['total_components'])
        cdx_dep = "Yes" if cdx['has_dependency_graph'] else "No"
        
        print(f"{repo:<12} {tool:<8} {'CycloneDX':<12} {cdx['total_components']:<12} {cdx_purl_pct:<10} {cdx_hash_pct:<10} {cdx_lic_pct:<12} {cdx_dep:<10}")
        
        # SPDX row
        spdx_purl_pct = calculate_percentage(spdx['with_purl'], spdx['total_components'])
        spdx_hash_pct = calculate_percentage(spdx['with_checksums'], spdx['total_components'])
        spdx_lic_pct = calculate_percentage(spdx['with_licenses'], spdx['total_components'])
        spdx_dep = "Yes" if spdx['has_dependency_graph'] else "No"
        
        print(f"{'':<12} {'':<8} {'SPDX':<12} {spdx['total_components']:<12} {spdx_purl_pct:<10} {spdx_hash_pct:<10} {spdx_lic_pct:<12} {spdx_dep:<10}")
        print("-" * 100)
    
    # Print key findings
    print("\n" + "="*100)
    print("KEY FINDINGS:")
    print("="*100)
    
    # Calculate averages
    total_cdx_comps = sum(s['cdx']['total_components'] for s in summaries)
    total_spdx_comps = sum(s['spdx']['total_components'] for s in summaries)
    
    avg_cdx_purl = sum(calculate_percentage(s['cdx']['with_purl'], s['cdx']['total_components']) for s in summaries) / len(summaries)
    avg_spdx_purl = sum(calculate_percentage(s['spdx']['with_purl'], s['spdx']['total_components']) for s in summaries) / len(summaries)
    
    avg_cdx_hash = sum(calculate_percentage(s['cdx']['with_hashes'], s['cdx']['total_components']) for s in summaries) / len(summaries)
    avg_spdx_hash = sum(calculate_percentage(s['spdx']['with_checksums'], s['spdx']['total_components']) for s in summaries) / len(summaries)
    
    print(f"\n1. Component Detection:")
    print(f"   - Total components in CycloneDX: {total_cdx_comps}")
    print(f"   - Total components in SPDX: {total_spdx_comps}")
    print(f"   - Difference: {abs(total_cdx_comps - total_spdx_comps)}")
    
    print(f"\n2. PURL Coverage (average):")
    print(f"   - CycloneDX: {avg_cdx_purl:.1f}%")
    print(f"   - SPDX: {avg_spdx_purl:.1f}%")
    
    print(f"\n3. Hash/Checksum Coverage (average):")
    print(f"   - CycloneDX: {avg_cdx_hash:.1f}%")
    print(f"   - SPDX: {avg_spdx_hash:.1f}%")
    
    # Dependency graph presence
    cdx_with_deps = sum(1 for s in summaries if s['cdx']['has_dependency_graph'])
    spdx_with_deps = sum(1 for s in summaries if s['spdx']['has_dependency_graph'])
    
    print(f"\n4. Dependency Graph Presence:")
    print(f"   - CycloneDX: {cdx_with_deps}/{len(summaries)} SBOMs")
    print(f"   - SPDX: {spdx_with_deps}/{len(summaries)} SBOMs")
    
    # Vulnerability data
    cdx_with_vulns = sum(1 for s in summaries if s['cdx']['has_vulnerabilities'])
    print(f"\n5. Vulnerability Data:")
    print(f"   - CycloneDX: {cdx_with_vulns}/{len(summaries)} SBOMs include vulnerability data")
    print(f"   - SPDX: 0/{len(summaries)} (SPDX 2.x does not support vulnerability field)")
    
    print("\n" + "="*100)

if __name__ == "__main__":
    main()