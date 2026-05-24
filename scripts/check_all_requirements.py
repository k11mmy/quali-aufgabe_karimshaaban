from pathlib import Path
from check_requirements import analyze_sbom_compliance, print_compliance_report

repos = ['axios', 'django', 'express', 'flask', 'next.js', 'requests', 'rich', 'ripgrep', 'serde', 'tokio']
tools = ['syft', 'trivy']
formats = ['cyclonedx', 'spdx']

def aggregate_results(all_results):
    """Aggregate results by tool and format"""
    aggregated = {}
    
    for tool in tools:
        for fmt in formats:
            key = f"{tool}-{fmt}"
            aggregated[key] = {
                'count': 0,
                'metadata': {'has_timestamp': 0, 'has_creator': 0, 'has_tool_info': 0},
                'component_identity': {'complete_identity_pct': []},
                'unique_identifiers': {'purl_pct': [], 'cpe_pct': [], 'any_identifier_pct': []},
                'provenance': {'any_provenance_pct': []},
                'dependency_graph': {'has_dependency_graph': 0},
                'completeness': {'has_completeness_indicators': 0},
                'vulnerability': {'has_vulnerability_field': 0},
                'cryptographic_integrity': {'hash_pct': [], 'sha512_pct': [], 'meets_bsi_requirement': 0},
                'authenticity': {'has_embedded_signature': 0, 'has_signature_reference': 0}
            }
    
    for result in all_results:
        tool = result['tool']
        fmt = result['format_short']
        key = f"{tool}-{fmt}"
        
        agg = aggregated[key]
        agg['count'] += 1
        
        # Metadata
        if result['data']['metadata']['has_timestamp']:
            agg['metadata']['has_timestamp'] += 1
        if result['data']['metadata']['has_creator']:
            agg['metadata']['has_creator'] += 1
        if result['data']['metadata']['has_tool_info']:
            agg['metadata']['has_tool_info'] += 1
        
        # Component Identity
        agg['component_identity']['complete_identity_pct'].append(
            result['data']['component_identity']['complete_identity_pct']
        )
        
        # Unique Identifiers
        agg['unique_identifiers']['purl_pct'].append(
            result['data']['unique_identifiers']['purl_pct']
        )
        agg['unique_identifiers']['cpe_pct'].append(
            result['data']['unique_identifiers']['cpe_pct']
        )
        agg['unique_identifiers']['any_identifier_pct'].append(
            result['data']['unique_identifiers']['any_identifier_pct']
        )
        
        # Provenance
        agg['provenance']['any_provenance_pct'].append(
            result['data']['provenance']['any_provenance_pct']
        )
        
        # Dependency Graph
        if result['data']['dependency_graph']['has_dependency_graph']:
            agg['dependency_graph']['has_dependency_graph'] += 1
        
        # Completeness
        if result['data']['completeness']['has_completeness_indicators']:
            agg['completeness']['has_completeness_indicators'] += 1
        
        # Vulnerability
        if result['data']['vulnerability']['has_vulnerability_field']:
            agg['vulnerability']['has_vulnerability_field'] += 1
        
        # Cryptographic Integrity
        agg['cryptographic_integrity']['hash_pct'].append(
            result['data']['cryptographic_integrity']['hash_pct']
        )
        agg['cryptographic_integrity']['sha512_pct'].append(
            result['data']['cryptographic_integrity']['sha512_pct']
        )
        if result['data']['cryptographic_integrity']['meets_bsi_requirement']:
            agg['cryptographic_integrity']['meets_bsi_requirement'] += 1
        
        # Authenticity
        if result['data']['authenticity']['has_embedded_signature']:
            agg['authenticity']['has_embedded_signature'] += 1
        if result['data']['authenticity']['has_signature_reference']:
            agg['authenticity']['has_signature_reference'] += 1
    
    return aggregated

def print_summary_table(aggregated):
    """Print summary table for LaTeX"""
    print("\n" + "="*100)
    print("SUMMARY: Security Requirements Compliance")
    print("="*100 + "\n")
    
    print(f"{'Requirement':<40} {'Syft CDX':<15} {'Trivy CDX':<15} {'Syft SPDX':<15} {'Trivy SPDX':<15}")
    print("-" * 100)
    
    # Helper function to calculate average
    def avg(lst):
        return round(sum(lst) / len(lst), 1) if lst else 0
    
    # 1. SBOM Metadata
    print("\n1. SBOM METADATA")
    for key in ['syft-cyclonedx', 'trivy-cyclonedx', 'syft-spdx', 'trivy-spdx']:
        agg = aggregated[key]
        count = agg['count']
        ts = f"{agg['metadata']['has_timestamp']}/{count}"
        cr = f"{agg['metadata']['has_creator']}/{count}"
        tl = f"{agg['metadata']['has_tool_info']}/{count}"
    
    print(f"{'  Timestamp':<40} {aggregated['syft-cyclonedx']['metadata']['has_timestamp']}/10 {aggregated['trivy-cyclonedx']['metadata']['has_timestamp']}/10 {aggregated['syft-spdx']['metadata']['has_timestamp']}/10 {aggregated['trivy-spdx']['metadata']['has_timestamp']}/10")
    print(f"{'  Creator':<40} {aggregated['syft-cyclonedx']['metadata']['has_creator']}/10 {aggregated['trivy-cyclonedx']['metadata']['has_creator']}/10 {aggregated['syft-spdx']['metadata']['has_creator']}/10 {aggregated['trivy-spdx']['metadata']['has_creator']}/10")
    print(f"{'  Tool Info':<40} {aggregated['syft-cyclonedx']['metadata']['has_tool_info']}/10 {aggregated['trivy-cyclonedx']['metadata']['has_tool_info']}/10 {aggregated['syft-spdx']['metadata']['has_tool_info']}/10 {aggregated['trivy-spdx']['metadata']['has_tool_info']}/10")
    
    # 2. Component Identity
    print("\n2. COMPONENT IDENTITY")
    print(f"{'  Name + Version (avg %)':<40} {avg(aggregated['syft-cyclonedx']['component_identity']['complete_identity_pct']):<15.1f} {avg(aggregated['trivy-cyclonedx']['component_identity']['complete_identity_pct']):<15.1f} {avg(aggregated['syft-spdx']['component_identity']['complete_identity_pct']):<15.1f} {avg(aggregated['trivy-spdx']['component_identity']['complete_identity_pct']):<15.1f}")
    
    # 3. Unique Identifiers
    print("\n3. UNIQUE IDENTIFIERS")
    print(f"{'  PURL (avg %)':<40} {avg(aggregated['syft-cyclonedx']['unique_identifiers']['purl_pct']):<15.1f} {avg(aggregated['trivy-cyclonedx']['unique_identifiers']['purl_pct']):<15.1f} {avg(aggregated['syft-spdx']['unique_identifiers']['purl_pct']):<15.1f} {avg(aggregated['trivy-spdx']['unique_identifiers']['purl_pct']):<15.1f}")
    print(f"{'  CPE (avg %)':<40} {avg(aggregated['syft-cyclonedx']['unique_identifiers']['cpe_pct']):<15.1f} {avg(aggregated['trivy-cyclonedx']['unique_identifiers']['cpe_pct']):<15.1f} {avg(aggregated['syft-spdx']['unique_identifiers']['cpe_pct']):<15.1f} {avg(aggregated['trivy-spdx']['unique_identifiers']['cpe_pct']):<15.1f}")
    print(f"{'  Any Identifier (avg %)':<40} {avg(aggregated['syft-cyclonedx']['unique_identifiers']['any_identifier_pct']):<15.1f} {avg(aggregated['trivy-cyclonedx']['unique_identifiers']['any_identifier_pct']):<15.1f} {avg(aggregated['syft-spdx']['unique_identifiers']['any_identifier_pct']):<15.1f} {avg(aggregated['trivy-spdx']['unique_identifiers']['any_identifier_pct']):<15.1f}")
    
    # 4. Provenance
    print("\n4. PROVENANCE")
    print(f"{'  Any Provenance (avg %)':<40} {avg(aggregated['syft-cyclonedx']['provenance']['any_provenance_pct']):<15.1f} {avg(aggregated['trivy-cyclonedx']['provenance']['any_provenance_pct']):<15.1f} {avg(aggregated['syft-spdx']['provenance']['any_provenance_pct']):<15.1f} {avg(aggregated['trivy-spdx']['provenance']['any_provenance_pct']):<15.1f}")
    
    # 5. Dependency Graph
    print("\n5. DEPENDENCY GRAPH")
    print(f"{'  Has Dependency Graph':<40} {aggregated['syft-cyclonedx']['dependency_graph']['has_dependency_graph']}/10 {aggregated['trivy-cyclonedx']['dependency_graph']['has_dependency_graph']}/10 {aggregated['syft-spdx']['dependency_graph']['has_dependency_graph']}/10 {aggregated['trivy-spdx']['dependency_graph']['has_dependency_graph']}/10")
    
    # 6. Completeness Indicators
    print("\n6. COMPLETENESS INDICATORS")
    print(f"{'  Has Indicators':<40} {aggregated['syft-cyclonedx']['completeness']['has_completeness_indicators']}/10 {aggregated['trivy-cyclonedx']['completeness']['has_completeness_indicators']}/10 {aggregated['syft-spdx']['completeness']['has_completeness_indicators']}/10 {aggregated['trivy-spdx']['completeness']['has_completeness_indicators']}/10")
    
    # 7. Vulnerability Data
    print("\n7. VULNERABILITY DATA")
    print(f"{'  Has Vulnerability Field':<40} {aggregated['syft-cyclonedx']['vulnerability']['has_vulnerability_field']}/10 {aggregated['trivy-cyclonedx']['vulnerability']['has_vulnerability_field']}/10 {aggregated['syft-spdx']['vulnerability']['has_vulnerability_field']}/10 {aggregated['trivy-spdx']['vulnerability']['has_vulnerability_field']}/10")
    
    # 8. Cryptographic Integrity
    print("\n8. CRYPTOGRAPHIC INTEGRITY")
    print(f"{'  Hash Coverage (avg %)':<40} {avg(aggregated['syft-cyclonedx']['cryptographic_integrity']['hash_pct']):<15.1f} {avg(aggregated['trivy-cyclonedx']['cryptographic_integrity']['hash_pct']):<15.1f} {avg(aggregated['syft-spdx']['cryptographic_integrity']['hash_pct']):<15.1f} {avg(aggregated['trivy-spdx']['cryptographic_integrity']['hash_pct']):<15.1f}")
    print(f"{'  SHA-512 Coverage (avg %)':<40} {avg(aggregated['syft-cyclonedx']['cryptographic_integrity']['sha512_pct']):<15.1f} {avg(aggregated['trivy-cyclonedx']['cryptographic_integrity']['sha512_pct']):<15.1f} {avg(aggregated['syft-spdx']['cryptographic_integrity']['sha512_pct']):<15.1f} {avg(aggregated['trivy-spdx']['cryptographic_integrity']['sha512_pct']):<15.1f}")
    print(f"{'  Meets BSI Requirement':<40} {aggregated['syft-cyclonedx']['cryptographic_integrity']['meets_bsi_requirement']}/10 {aggregated['trivy-cyclonedx']['cryptographic_integrity']['meets_bsi_requirement']}/10 {aggregated['syft-spdx']['cryptographic_integrity']['meets_bsi_requirement']}/10 {aggregated['trivy-spdx']['cryptographic_integrity']['meets_bsi_requirement']}/10")
    
    # 9. SBOM Authenticity
    print("\n9. SBOM AUTHENTICITY")
    print(f"{'  Has Signature':<40} {aggregated['syft-cyclonedx']['authenticity']['has_embedded_signature']}/10 {aggregated['trivy-cyclonedx']['authenticity']['has_embedded_signature']}/10 {aggregated['syft-spdx']['authenticity']['has_embedded_signature']}/10 {aggregated['trivy-spdx']['authenticity']['has_embedded_signature']}/10")
    
    print("\n" + "="*100)

def main():
    all_results = []
    
    for repo in repos:
        for tool in tools:
            for fmt in formats:
                file_name = f"{repo}-{tool}-{fmt}.json"
                
                if not Path(file_name).exists():
                    print(f"⚠️  Skipping {file_name}: File not found")
                    continue
                
                try:
                    results = analyze_sbom_compliance(file_name)
                    print_compliance_report(results)
                    
                    all_results.append({
                        'repo': repo,
                        'tool': tool,
                        'format_short': fmt,
                        'data': results
                    })
                    
                except Exception as e:
                    print(f"❌ Error processing {file_name}: {str(e)}")
                    continue
    
    # Print aggregated summary
    aggregated = aggregate_results(all_results)
    print_summary_table(aggregated)

if __name__ == "__main__":
    main()