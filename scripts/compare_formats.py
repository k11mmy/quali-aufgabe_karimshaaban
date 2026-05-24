import json
from pathlib import Path

def analyze_cyclonedx(file_path):
    with open(file_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    components = data.get('components', [])
    metadata = data.get('metadata', {})
    dependencies = data.get('dependencies', [])
    
    # Category 1: Identification
    total = len(components)
    with_name_version = sum(1 for c in components if c.get('name') and c.get('version'))
    with_purl = sum(1 for c in components if c.get('purl'))
    with_cpe = sum(1 for c in components if c.get('cpe'))
    
    # Category 2: Integrity
    with_hashes = sum(1 for c in components if c.get('hashes'))
    hash_algorithms = set()
    for c in components:
        if c.get('hashes'):
            hash_algorithms.update(h.get('alg') for h in c['hashes'])
    
    # Category 3: Licensing
    with_licenses = sum(1 for c in components if c.get('licenses'))
    
    # Category 4: Dependencies
    has_dep_graph = len(dependencies) > 0
    components_with_deps = len(dependencies)
    
    # Category 5: Provenance
    with_supplier = sum(1 for c in components if c.get('supplier'))
    with_author = sum(1 for c in components if c.get('author'))
    with_download_location = sum(1 for c in components 
                                  if c.get('externalReferences') and 
                                  any(ref.get('type') == 'distribution' 
                                      for ref in c['externalReferences']))
    
    # Category 6: Metadata
    has_timestamp = 'timestamp' in metadata
    has_tools = 'tools' in metadata
    spec_version = data.get('specVersion', 'unknown')
    
    # Category 7: Vulnerabilities
    has_vulns = 'vulnerabilities' in data
    vuln_count = len(data.get('vulnerabilities', []))
    
    return {
        'format': 'CycloneDX',
        'spec_version': spec_version,
        # Category 1
        'total_components': total,
        'with_name_version': with_name_version,
        'with_purl': with_purl,
        'with_cpe': with_cpe,
        # Category 2
        'with_hashes': with_hashes,
        'hash_algorithms': list(hash_algorithms),
        # Category 3
        'with_licenses': with_licenses,
        # Category 4
        'has_dependency_graph': has_dep_graph,
        'components_with_deps': components_with_deps,
        # Category 5
        'with_supplier': with_supplier,
        'with_author': with_author,
        'with_download_location': with_download_location,
        # Category 6
        'has_timestamp': has_timestamp,
        'has_tools': has_tools,
        # Category 7
        'has_vulnerabilities': has_vulns,
        'vulnerability_count': vuln_count
    }

def analyze_spdx(file_path):
    with open(file_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    packages = data.get('packages', [])
    relationships = data.get('relationships', [])
    creation_info = data.get('creationInfo', {})
    
    # Category 1: Identification
    total = len(packages)
    with_name_version = sum(1 for p in packages if p.get('name') and p.get('versionInfo'))
    
    with_purl = 0
    with_cpe = 0
    for p in packages:
        ext_refs = p.get('externalRefs', [])
        if any(ref.get('referenceType') == 'purl' for ref in ext_refs):
            with_purl += 1
        if any(ref.get('referenceType') in ['cpe23Type', 'cpe22Type'] for ref in ext_refs):
            with_cpe += 1
    
    # Category 2: Integrity
    with_checksums = sum(1 for p in packages if p.get('checksums'))
    hash_algorithms = set()
    for p in packages:
        if p.get('checksums'):
            hash_algorithms.update(cs.get('algorithm') for cs in p['checksums'])
    
    # Category 3: Licensing
    with_licenses = sum(1 for p in packages 
                        if p.get('licenseConcluded') or p.get('licenseDeclared'))
    
    # Category 4: Dependencies
    depends_on_rels = [r for r in relationships if r.get('relationshipType') == 'DEPENDS_ON']
    has_dep_graph = len(depends_on_rels) > 0
    
    # Category 5: Provenance
    with_supplier = sum(1 for p in packages if p.get('supplier'))
    with_originator = sum(1 for p in packages if p.get('originator'))
    with_download_location = sum(1 for p in packages 
                                  if p.get('downloadLocation') and 
                                  p['downloadLocation'] != 'NOASSERTION')
    
    # Category 6: Metadata
    has_creation_info = 'created' in creation_info
    has_creators = 'creators' in creation_info
    spdx_version = data.get('spdxVersion', 'unknown')
    
    return {
        'format': 'SPDX',
        'spec_version': spdx_version,
        # Category 1
        'total_components': total,
        'with_name_version': with_name_version,
        'with_purl': with_purl,
        'with_cpe': with_cpe,
        # Category 2
        'with_checksums': with_checksums,
        'hash_algorithms': list(hash_algorithms),
        # Category 3
        'with_licenses': with_licenses,
        # Category 4
        'has_dependency_graph': has_dep_graph,
        'dependency_relationships': len(depends_on_rels),
        # Category 5
        'with_supplier': with_supplier,
        'with_originator': with_originator,
        'with_download_location': with_download_location,
        # Category 6
        'has_creation_info': has_creation_info,
        'has_creators': has_creators,
        # Category 7 (SPDX 2.x doesn't have this)
        'has_vulnerabilities': False,
        'vulnerability_count': 0
    }

def print_comparison(cdx, spdx, repo_name, tool_name):
    print(f"\n{'='*80}")
    print(f"Repository: {repo_name} | Tool: {tool_name}")
    print(f"{'='*80}\n")
    
    print(f"{'Metric':<40} {'CycloneDX':<20} {'SPDX':<20}")
    print(f"{'-'*80}")
    
    # Spec version
    print(f"{'Specification Version':<40} {cdx['spec_version']:<20} {spdx['spec_version']:<20}")
    
    print(f"\n--- CATEGORY 1: Component Identification ---")
    print(f"{'Total Components':<40} {cdx['total_components']:<20} {spdx['total_components']:<20}")
    print(f"{'With Name AND Version':<40} {cdx['with_name_version']:<20} {spdx['with_name_version']:<20}")
    print(f"{'With PURL':<40} {cdx['with_purl']:<20} {spdx['with_purl']:<20}")
    print(f"{'With CPE':<40} {cdx['with_cpe']:<20} {spdx['with_cpe']:<20}")
    
    print(f"\n--- CATEGORY 2: Integrity Verification ---")
    print(f"{'With Hashes/Checksums':<40} {cdx['with_hashes']:<20} {spdx['with_checksums']:<20}")
    print(f"{'Hash Algorithms Used':<40} {', '.join(cdx['hash_algorithms']) if cdx['hash_algorithms'] else 'None':<20} {', '.join(spdx['hash_algorithms']) if spdx['hash_algorithms'] else 'None':<20}")
    
    print(f"\n--- CATEGORY 3: Licensing ---")
    print(f"{'With License Info':<40} {cdx['with_licenses']:<20} {spdx['with_licenses']:<20}")
    
    print(f"\n--- CATEGORY 4: Dependencies ---")
    print(f"{'Has Dependency Graph':<40} {str(cdx['has_dependency_graph']):<20} {str(spdx['has_dependency_graph']):<20}")
    cdx_dep_info = cdx.get('components_with_deps', 'N/A')
    spdx_dep_info = spdx.get('dependency_relationships', 'N/A')
    print(f"{'Dependency Entries':<40} {str(cdx_dep_info):<20} {str(spdx_dep_info):<20}")
    
    print(f"\n--- CATEGORY 5: Provenance ---")
    print(f"{'With Supplier/Originator':<40} {cdx['with_supplier']:<20} {spdx['with_supplier']:<20}")
    print(f"{'With Download Location':<40} {cdx['with_download_location']:<20} {spdx['with_download_location']:<20}")
    
    print(f"\n--- CATEGORY 6: Metadata Quality ---")
    print(f"{'Has Timestamp/Creation Date':<40} {str(cdx['has_timestamp']):<20} {str(spdx['has_creation_info']):<20}")
    print(f"{'Has Tool/Creator Info':<40} {str(cdx['has_tools']):<20} {str(spdx['has_creators']):<20}")
    
    print(f"\n--- CATEGORY 7: Vulnerability Data ---")
    print(f"{'Has Vulnerability Info':<40} {str(cdx['has_vulnerabilities']):<20} {str(spdx['has_vulnerabilities']):<20}")
    print(f"{'Vulnerability Count':<40} {cdx['vulnerability_count']:<20} {spdx['vulnerability_count']:<20}")

# Usage
if __name__ == "__main__":
    import sys
    if len(sys.argv) != 4:
        print("Usage: python compare_formats.py <repo-name> <cyclonedx-file> <spdx-file>")
        sys.exit(1)
    
    repo = sys.argv[1]
    tool = 'syft' if 'syft' in sys.argv[2] else 'trivy'
    
    cdx = analyze_cyclonedx(sys.argv[2])
    spdx = analyze_spdx(sys.argv[3])
    print_comparison(cdx, spdx, repo, tool)