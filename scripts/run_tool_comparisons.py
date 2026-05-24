import subprocess
from pathlib import Path
from compare_tools import analyze_sbom_tool_agnostic, print_tool_comparison, generate_tool_summary, calculate_percentage

repos = ['axios', 'django', 'express', 'flask', 'next.js', 'requests', 'rich', 'ripgrep', 'serde', 'tokio']
formats = ['cyclonedx', 'spdx']

def main():
    all_summaries = []
    
    for repo in repos:
        for fmt in formats:
            syft_file = f"{repo}-syft-{fmt}.json"
            trivy_file = f"{repo}-trivy-{fmt}.json"
            
            if not Path(syft_file).exists() or not Path(trivy_file).exists():
                print(f"⚠️  Skipping {repo}-{fmt}: Files not found")
                continue
            
            try:
                syft_data = analyze_sbom_tool_agnostic(syft_file)
                trivy_data = analyze_sbom_tool_agnostic(trivy_file)
                
                format_name = 'CycloneDX' if fmt == 'cyclonedx' else 'SPDX'
                
                print_tool_comparison(syft_data, trivy_data, repo, format_name)
                
                summary = generate_tool_summary(syft_data, trivy_data, repo, format_name)
                print(f"\n📊 SUMMARY for {repo} ({format_name}):")
                for line in summary:
                    print(line)
                
                all_summaries.append({
                    'repo': repo,
                    'format': format_name,
                    'syft': syft_data,
                    'trivy': trivy_data,
                    'summary': summary
                })
                
                print("\n" + "="*80 + "\n")
                
            except Exception as e:
                print(f"❌ Error processing {repo}-{fmt}: {str(e)}")
                continue
    
    print_final_tool_overview(all_summaries)

def print_final_tool_overview(summaries):
    """Print final overview of tool comparison"""
    
    print("\n" + "="*100)
    print("FINAL OVERVIEW: Syft vs Trivy Across All Repositories")
    print("="*100 + "\n")
    
    print(f"{'Repository':<12} {'Format':<12} {'Tool':<10} {'Components':<12} {'PURL %':<10} {'CPE %':<10} {'Hash %':<10} {'Dep Graph':<10}")
    print("-" * 100)
    
    for item in summaries:
        repo = item['repo']
        fmt = item['format']
        syft = item['syft']
        trivy = item['trivy']
        
        # Syft row
        syft_purl_pct = calculate_percentage(syft['with_purl'], syft['total_components'])
        syft_cpe_pct = calculate_percentage(syft['with_cpe'], syft['total_components'])
        syft_hash_pct = calculate_percentage(syft['with_hashes'], syft['total_components'])
        syft_dep = "Yes" if syft['has_dependency_graph'] else "No"
        
        print(f"{repo:<12} {fmt:<12} {'Syft':<10} {syft['total_components']:<12} {syft_purl_pct:<10.1f} {syft_cpe_pct:<10.1f} {syft_hash_pct:<10.1f} {syft_dep:<10}")
        
        # Trivy row
        trivy_purl_pct = calculate_percentage(trivy['with_purl'], trivy['total_components'])
        trivy_cpe_pct = calculate_percentage(trivy['with_cpe'], trivy['total_components'])
        trivy_hash_pct = calculate_percentage(trivy['with_hashes'], trivy['total_components'])
        trivy_dep = "Yes" if trivy['has_dependency_graph'] else "No"
        
        print(f"{'':<12} {'':<12} {'Trivy':<10} {trivy['total_components']:<12} {trivy_purl_pct:<10.1f} {trivy_cpe_pct:<10.1f} {trivy_hash_pct:<10.1f} {trivy_dep:<10}")
        print("-" * 100)
    
    # Key findings
    print("\n" + "="*100)
    print("KEY FINDINGS:")
    print("="*100)
    
    total_syft_comps = sum(s['syft']['total_components'] for s in summaries)
    total_trivy_comps = sum(s['trivy']['total_components'] for s in summaries)
    
    avg_syft_purl = sum(calculate_percentage(s['syft']['with_purl'], s['syft']['total_components']) for s in summaries) / len(summaries)
    avg_trivy_purl = sum(calculate_percentage(s['trivy']['with_purl'], s['trivy']['total_components']) for s in summaries) / len(summaries)
    
    avg_syft_cpe = sum(calculate_percentage(s['syft']['with_cpe'], s['syft']['total_components']) for s in summaries) / len(summaries)
    avg_trivy_cpe = sum(calculate_percentage(s['trivy']['with_cpe'], s['trivy']['total_components']) for s in summaries) / len(summaries)
    
    print(f"\n1. Component Detection:")
    print(f"   - Syft total: {total_syft_comps}")
    print(f"   - Trivy total: {total_trivy_comps}")
    print(f"   - Difference: {abs(total_syft_comps - total_trivy_comps)} ({((total_syft_comps/total_trivy_comps - 1) * 100):.1f}%)")
    
    print(f"\n2. PURL Coverage (average):")
    print(f"   - Syft: {avg_syft_purl:.1f}%")
    print(f"   - Trivy: {avg_trivy_purl:.1f}%")
    
    print(f"\n3. CPE Coverage (average):")
    print(f"   - Syft: {avg_syft_cpe:.1f}%")
    print(f"   - Trivy: {avg_trivy_cpe:.1f}%")
    
    syft_with_deps = sum(1 for s in summaries if s['syft']['has_dependency_graph'])
    trivy_with_deps = sum(1 for s in summaries if s['trivy']['has_dependency_graph'])
    
    print(f"\n4. Dependency Graph Presence:")
    print(f"   - Syft: {syft_with_deps}/{len(summaries)} SBOMs")
    print(f"   - Trivy: {trivy_with_deps}/{len(summaries)} SBOMs")
    
    print("\n" + "="*100)

if __name__ == "__main__":
    main()