import json
from pathlib import Path

def analyze_sbom_tool_agnostic(file_path):
    """Analyze SBOM regardless of format (CycloneDX or SPDX)"""
    with open(file_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    # Detect format
    if 'bomFormat' in data and data['bomFormat'] == 'CycloneDX':
        return analyze_cyclonedx_for_tool(data)
    elif 'spdxVersion' in data:
        return analyze_spdx_for_tool(data)
    else:
        raise ValueError(f"Unknown SBOM format in {file_path}")

def analyze_cyclonedx_for_tool(data):
    """Extract tool-comparison metrics from CycloneDX"""
    components = data.get('components', [])
    metadata = data.get('metadata', {})
    dependencies = data.get('dependencies', [])
    
    # Category 1: Detection
    total = len(components)
    type_distribution = {}
    for c in components:
        comp_type = c.get('type', 'unknown')
        type_distribution[comp_type] = type_distribution.get(comp_type, 0) + 1
    
    # Category 2: Identifiers
    with_purl = sum(1 for c in components if c.get('purl'))
    with_cpe = sum(1 for c in components if c.get('cpe'))
    
    # Validate PURL format
    valid_purls = 0
    for c in components:
        purl = c.get('purl', '')
        if purl and purl.startswith('pkg:') and '@' in purl:
            valid_purls += 1
    
    # Category 3: Metadata
    with_licenses = sum(1 for c in components if c.get('licenses'))
    with_hashes = sum(1 for c in components if c.get('hashes'))
    with_version = sum(1 for c in components if c.get('version'))
    
    hash_algorithms = set()
    for c in components:
        if c.get('hashes'):
            hash_algorithms.update(h.get('alg') for h in c['hashes'])
    
    # Category 4: Dependencies
    has_dep_graph = len(dependencies) > 0
    dep_count = len(dependencies)
    
    # Check for scope indicators
    scoped_deps = sum(1 for c in components if c.get('scope'))
    
    # Category 5: Provenance
    with_supplier = sum(1 for c in components if c.get('supplier'))
    with_author = sum(1 for c in components if c.get('author'))
    
    with_download_location = 0
    for c in components:
        ext_refs = c.get('externalReferences', [])
        if any(ref.get('type') == 'distribution' for ref in ext_refs):
            with_download_location += 1
    
    # Category 6: Tool metadata
    tools = metadata.get('tools', [])
    tool_name = 'unknown'
    tool_version = 'unknown'
    if tools:
        if isinstance(tools, list) and len(tools) > 0:
            tool_name = tools[0].get('name', 'unknown')
            tool_version = tools[0].get('version', 'unknown')
    
    timestamp = metadata.get('timestamp', 'unknown')
    
    return {
        'format': 'CycloneDX',
        'spec_version': data.get('specVersion', 'unknown'),
        # Category 1
        'total_components': total,
        'type_distribution': type_distribution,
        # Category 2
        'with_purl': with_purl,
        'with_cpe': with_cpe,
        'valid_purls': valid_purls,
        # Category 3
        'with_licenses': with_licenses,
        'with_hashes': with_hashes,
        'with_version': with_version,
        'hash_algorithms': list(hash_algorithms),
        # Category 4
        'has_dependency_graph': has_dep_graph,
        'dependency_count': dep_count,
        'scoped_components': scoped_deps,
        # Category 5
        'with_supplier': with_supplier,
        'with_author': with_author,
        'with_download_location': with_download_location,
        # Category 6
        'tool_name': tool_name,
        'tool_version': tool_version,
        'timestamp': timestamp
    }

def analyze_spdx_for_tool(data):
    """Extract tool-comparison metrics from SPDX"""
    packages = data.get('packages', [])
    relationships = data.get('relationships', [])
    creation_info = data.get('creationInfo', {})
    
    # Category 1: Detection
    total = len(packages)
    type_distribution = {}
    for p in packages:
        # SPDX doesn't have explicit types, infer from primary purpose
        pkg_type = 'library'  # Default assumption
        type_distribution[pkg_type] = type_distribution.get(pkg_type, 0) + 1
    
    # Category 2: Identifiers
    with_purl = 0
    with_cpe = 0
    valid_purls = 0
    
    for p in packages:
        ext_refs = p.get('externalRefs', [])
        for ref in ext_refs:
            if ref.get('referenceType') == 'purl':
                with_purl += 1
                purl = ref.get('referenceLocator', '')
                if purl.startswith('pkg:') and '@' in purl:
                    valid_purls += 1
            if ref.get('referenceType') in ['cpe23Type', 'cpe22Type']:
                with_cpe += 1
    
    # Category 3: Metadata
    with_licenses = sum(1 for p in packages 
                        if p.get('licenseConcluded') or p.get('licenseDeclared'))
    with_checksums = sum(1 for p in packages if p.get('checksums'))
    with_version = sum(1 for p in packages if p.get('versionInfo'))
    
    hash_algorithms = set()
    for p in packages:
        if p.get('checksums'):
            hash_algorithms.update(cs.get('algorithm') for cs in p['checksums'])
    
    # Category 4: Dependencies
    depends_on_rels = [r for r in relationships if r.get('relationshipType') == 'DEPENDS_ON']
    dev_deps = [r for r in relationships if r.get('relationshipType') == 'DEV_DEPENDENCY_OF']
    has_dep_graph = len(depends_on_rels) > 0
    
    # Category 5: Provenance
    with_supplier = sum(1 for p in packages if p.get('supplier'))
    with_originator = sum(1 for p in packages if p.get('originator'))
    with_download_location = sum(1 for p in packages 
                                  if p.get('downloadLocation') and 
                                  p['downloadLocation'] != 'NOASSERTION')
    
    # Category 6: Tool metadata
    creators = creation_info.get('creators', [])
    tool_name = 'unknown'
    tool_version = 'unknown'
    for creator in creators:
        if creator.startswith('Tool:'):
            tool_info = creator.replace('Tool: ', '')
            if '-' in tool_info:
                tool_name, tool_version = tool_info.split('-', 1)
            else:
                tool_name = tool_info
    
    timestamp = creation_info.get('created', 'unknown')
    
    return {
        'format': 'SPDX',
        'spec_version': data.get('spdxVersion', 'unknown'),
        # Category 1
        'total_components': total,
        'type_distribution': type_distribution,
        # Category 2
        'with_purl': with_purl,
        'with_cpe': with_cpe,
        'valid_purls': valid_purls,
        # Category 3
        'with_licenses': with_licenses,
        'with_hashes': with_checksums,
        'with_version': with_version,
        'hash_algorithms': list(hash_algorithms),
        # Category 4
        'has_dependency_graph': has_dep_graph,
        'dependency_count': len(depends_on_rels),
        'dev_dependency_count': len(dev_deps),
        # Category 5
        'with_supplier': with_supplier,
        'with_originator': with_originator,
        'with_download_location': with_download_location,
        # Category 6
        'tool_name': tool_name,
        'tool_version': tool_version,
        'timestamp': timestamp
    }

def calculate_percentage(value, total):
    """Calculate percentage, handle division by zero"""
    if total == 0:
        return 0
    return round((value / total) * 100, 1)

def print_tool_comparison(tool1_data, tool2_data, repo_name, format_name):
    """Print comparison between two tools for same repo and format"""
    
    print(f"\n{'='*80}")
    print(f"Repository: {repo_name} | Format: {format_name}")
    print(f"Tool 1: {tool1_data['tool_name']} | Tool 2: {tool2_data['tool_name']}")
    print(f"{'='*80}\n")
    
    t1_total = tool1_data['total_components']
    t2_total = tool2_data['total_components']
    
    print(f"{'Metric':<40} {tool1_data['tool_name']:<20} {tool2_data['tool_name']:<20} {'Difference':<15}")
    print(f"{'-'*95}")
    
    # Category 1: Detection
    print(f"\n--- CATEGORY 1: Detection Capability ---")
    print(f"{'Total Components':<40} {t1_total:<20} {t2_total:<20} {t1_total - t2_total:<15}")
    
    # Category 2: Identifiers
    print(f"\n--- CATEGORY 2: Identifier Quality ---")
    t1_purl_pct = calculate_percentage(tool1_data['with_purl'], t1_total)
    t2_purl_pct = calculate_percentage(tool2_data['with_purl'], t2_total)
    print(f"{'PURL Coverage (%)':<40} {t1_purl_pct:<20} {t2_purl_pct:<20} {t1_purl_pct - t2_purl_pct:<15.1f}")
    
    t1_cpe_pct = calculate_percentage(tool1_data['with_cpe'], t1_total)
    t2_cpe_pct = calculate_percentage(tool2_data['with_cpe'], t2_total)
    print(f"{'CPE Coverage (%)':<40} {t1_cpe_pct:<20} {t2_cpe_pct:<20} {t1_cpe_pct - t2_cpe_pct:<15.1f}")
    
    t1_valid_purl_pct = calculate_percentage(tool1_data['valid_purls'], tool1_data['with_purl'])
    t2_valid_purl_pct = calculate_percentage(tool2_data['valid_purls'], tool2_data['with_purl'])
    print(f"{'Valid PURL Format (%)':<40} {t1_valid_purl_pct:<20} {t2_valid_purl_pct:<20} {t1_valid_purl_pct - t2_valid_purl_pct:<15.1f}")
    
    # Category 3: Metadata
    print(f"\n--- CATEGORY 3: Metadata Richness ---")
    t1_lic_pct = calculate_percentage(tool1_data['with_licenses'], t1_total)
    t2_lic_pct = calculate_percentage(tool2_data['with_licenses'], t2_total)
    print(f"{'License Coverage (%)':<40} {t1_lic_pct:<20} {t2_lic_pct:<20} {t1_lic_pct - t2_lic_pct:<15.1f}")
    
    t1_hash_pct = calculate_percentage(tool1_data['with_hashes'], t1_total)
    t2_hash_pct = calculate_percentage(tool2_data['with_hashes'], t2_total)
    print(f"{'Hash Coverage (%)':<40} {t1_hash_pct:<20} {t2_hash_pct:<20} {t1_hash_pct - t2_hash_pct:<15.1f}")
    
    t1_ver_pct = calculate_percentage(tool1_data['with_version'], t1_total)
    t2_ver_pct = calculate_percentage(tool2_data['with_version'], t2_total)
    print(f"{'Version Info (%)':<40} {t1_ver_pct:<20} {t2_ver_pct:<20} {t1_ver_pct - t2_ver_pct:<15.1f}")
    
    # Category 4: Dependencies
    print(f"\n--- CATEGORY 4: Dependency Analysis ---")
    print(f"{'Has Dependency Graph':<40} {str(tool1_data['has_dependency_graph']):<20} {str(tool2_data['has_dependency_graph']):<20}")
    print(f"{'Dependency Entries':<40} {tool1_data['dependency_count']:<20} {tool2_data['dependency_count']:<20} {tool1_data['dependency_count'] - tool2_data['dependency_count']:<15}")
    
    # Category 5: Provenance
    print(f"\n--- CATEGORY 5: Provenance Data ---")
    t1_supp_pct = calculate_percentage(tool1_data['with_supplier'], t1_total)
    t2_supp_pct = calculate_percentage(tool2_data['with_supplier'], t2_total)
    print(f"{'Supplier Coverage (%)':<40} {t1_supp_pct:<20} {t2_supp_pct:<20} {t1_supp_pct - t2_supp_pct:<15.1f}")
    
    t1_dl_pct = calculate_percentage(tool1_data['with_download_location'], t1_total)
    t2_dl_pct = calculate_percentage(tool2_data['with_download_location'], t2_total)
    print(f"{'Download Location (%)':<40} {t1_dl_pct:<20} {t2_dl_pct:<20} {t1_dl_pct - t2_dl_pct:<15.1f}")

def generate_tool_summary(tool1_data, tool2_data, repo_name, format_name):
    """Generate concise summary of tool differences"""
    summary = []
    
    t1_name = tool1_data['tool_name']
    t2_name = tool2_data['tool_name']
    
    # Component detection difference
    comp_diff = tool1_data['total_components'] - tool2_data['total_components']
    if abs(comp_diff) > 0:
        if comp_diff > 0:
            summary.append(f"  • {t1_name} detected {abs(comp_diff)} more components than {t2_name}")
        else:
            summary.append(f"  • {t2_name} detected {abs(comp_diff)} more components than {t1_name}")
    
    # PURL coverage
    t1_purl_pct = calculate_percentage(tool1_data['with_purl'], tool1_data['total_components'])
    t2_purl_pct = calculate_percentage(tool2_data['with_purl'], tool2_data['total_components'])
    if abs(t1_purl_pct - t2_purl_pct) > 5:
        summary.append(f"  • PURL: {t1_name} {t1_purl_pct}% vs {t2_name} {t2_purl_pct}%")
    
    # CPE coverage
    t1_cpe_pct = calculate_percentage(tool1_data['with_cpe'], tool1_data['total_components'])
    t2_cpe_pct = calculate_percentage(tool2_data['with_cpe'], tool2_data['total_components'])
    if abs(t1_cpe_pct - t2_cpe_pct) > 5:
        summary.append(f"  • CPE: {t1_name} {t1_cpe_pct}% vs {t2_name} {t2_cpe_pct}%")
    
    # Hash coverage
    t1_hash_pct = calculate_percentage(tool1_data['with_hashes'], tool1_data['total_components'])
    t2_hash_pct = calculate_percentage(tool2_data['with_hashes'], tool2_data['total_components'])
    if abs(t1_hash_pct - t2_hash_pct) > 5:
        summary.append(f"  • Hash: {t1_name} {t1_hash_pct}% vs {t2_name} {t2_hash_pct}%")
    
    # Dependency graph
    if tool1_data['has_dependency_graph'] != tool2_data['has_dependency_graph']:
        t1_dep = "present" if tool1_data['has_dependency_graph'] else "absent"
        t2_dep = "present" if tool2_data['has_dependency_graph'] else "absent"
        summary.append(f"  • Dependency graph: {t1_name} {t1_dep}, {t2_name} {t2_dep}")
    elif tool1_data['has_dependency_graph'] and tool2_data['has_dependency_graph']:
        dep_diff = tool1_data['dependency_count'] - tool2_data['dependency_count']
        if abs(dep_diff) > 10:
            summary.append(f"  • Dependency entries: {t1_name} {tool1_data['dependency_count']} vs {t2_name} {tool2_data['dependency_count']}")
    
    return summary

# Usage
if __name__ == "__main__":
    import sys
    if len(sys.argv) != 4:
        print("Usage: python compare_tools.py <repo-name> <tool1-sbom> <tool2-sbom>")
        print("Example: python compare_tools.py axios axios-syft-cyclonedx.json axios-trivy-cyclonedx.json")
        sys.exit(1)
    
    repo = sys.argv[1]
    
    # Detect format from filename
    if 'cyclonedx' in sys.argv[2].lower():
        format_name = 'CycloneDX'
    elif 'spdx' in sys.argv[2].lower():
        format_name = 'SPDX'
    else:
        format_name = 'Unknown'
    
    tool1 = analyze_sbom_tool_agnostic(sys.argv[2])
    tool2 = analyze_sbom_tool_agnostic(sys.argv[3])
    
    print_tool_comparison(tool1, tool2, repo, format_name)
    
    summary = generate_tool_summary(tool1, tool2, repo, format_name)
    print(f"\n📊 SUMMARY for {repo} ({format_name}):")
    for line in summary:
        print(line)
    print("\n" + "="*80 + "\n")