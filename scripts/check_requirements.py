import json
from pathlib import Path

def check_sbom_metadata(data, format_type):
    """Check SBOM metadata requirements"""
    if format_type == 'CycloneDX':
        metadata = data.get('metadata', {})
        has_timestamp = bool(metadata.get('timestamp'))
        
        tools = metadata.get('tools', [])
        has_tool_info = False
        tool_name = 'unknown'
        
        if tools:
            if isinstance(tools, list) and len(tools) > 0:
                has_tool_info = bool(tools[0].get('name'))
                tool_name = tools[0].get('name', 'unknown')
        
        # Creator is typically in tools for CycloneDX
        has_creator = has_tool_info
        
        return {
            'has_timestamp': has_timestamp,
            'has_creator': has_creator,
            'has_tool_info': has_tool_info,
            'tool_name': tool_name
        }
    
    else:  # SPDX
        creation_info = data.get('creationInfo', {})
        has_timestamp = bool(creation_info.get('created'))
        
        creators = creation_info.get('creators', [])
        has_creator = len(creators) > 0
        
        has_tool_info = any('Tool:' in c for c in creators)
        tool_name = 'unknown'
        for creator in creators:
            if creator.startswith('Tool:'):
                tool_name = creator.replace('Tool: ', '').split('-')[0]
                break
        
        return {
            'has_timestamp': has_timestamp,
            'has_creator': has_creator,
            'has_tool_info': has_tool_info,
            'tool_name': tool_name
        }

def check_component_identity(data, format_type):
    """Check component identity requirements"""
    if format_type == 'CycloneDX':
        components = data.get('components', [])
        total = len(components)
        
        with_name = sum(1 for c in components if c.get('name'))
        with_version = sum(1 for c in components if c.get('version'))
        with_type = sum(1 for c in components if c.get('type'))
        with_name_and_version = sum(1 for c in components 
                                     if c.get('name') and c.get('version'))
        
        return {
            'total_components': total,
            'with_name': with_name,
            'with_version': with_version,
            'with_type': with_type,
            'with_name_and_version': with_name_and_version,
            'name_pct': round((with_name / total * 100) if total > 0 else 0, 1),
            'version_pct': round((with_version / total * 100) if total > 0 else 0, 1),
            'type_pct': round((with_type / total * 100) if total > 0 else 0, 1),
            'complete_identity_pct': round((with_name_and_version / total * 100) if total > 0 else 0, 1)
        }
    
    else:  # SPDX
        packages = data.get('packages', [])
        total = len(packages)
        
        with_name = sum(1 for p in packages if p.get('name'))
        with_version = sum(1 for p in packages if p.get('versionInfo'))
        # SPDX doesn't have explicit type field
        with_type = 0
        with_name_and_version = sum(1 for p in packages 
                                     if p.get('name') and p.get('versionInfo'))
        
        return {
            'total_components': total,
            'with_name': with_name,
            'with_version': with_version,
            'with_type': with_type,
            'with_name_and_version': with_name_and_version,
            'name_pct': round((with_name / total * 100) if total > 0 else 0, 1),
            'version_pct': round((with_version / total * 100) if total > 0 else 0, 1),
            'type_pct': 0,  # Not applicable for SPDX
            'complete_identity_pct': round((with_name_and_version / total * 100) if total > 0 else 0, 1)
        }

def check_unique_identifiers(data, format_type):
    """Check unique identifier requirements (PURL, CPE, SWID)"""
    if format_type == 'CycloneDX':
        components = data.get('components', [])
        total = len(components)
        
        with_purl = sum(1 for c in components if c.get('purl'))
        with_cpe = sum(1 for c in components if c.get('cpe'))
        with_swid = sum(1 for c in components if c.get('swid'))
        
        # At least one identifier
        with_any_identifier = sum(1 for c in components 
                                  if c.get('purl') or c.get('cpe') or c.get('swid'))
        
        return {
            'with_purl': with_purl,
            'with_cpe': with_cpe,
            'with_swid': with_swid,
            'with_any_identifier': with_any_identifier,
            'purl_pct': round((with_purl / total * 100) if total > 0 else 0, 1),
            'cpe_pct': round((with_cpe / total * 100) if total > 0 else 0, 1),
            'swid_pct': round((with_swid / total * 100) if total > 0 else 0, 1),
            'any_identifier_pct': round((with_any_identifier / total * 100) if total > 0 else 0, 1)
        }
    
    else:  # SPDX
        packages = data.get('packages', [])
        total = len(packages)
        
        with_purl = 0
        with_cpe = 0
        with_swid = 0
        
        for p in packages:
            ext_refs = p.get('externalRefs', [])
            for ref in ext_refs:
                ref_type = ref.get('referenceType', '')
                if ref_type == 'purl':
                    with_purl += 1
                    break
            
            for ref in ext_refs:
                ref_type = ref.get('referenceType', '')
                if ref_type in ['cpe23Type', 'cpe22Type']:
                    with_cpe += 1
                    break
            
            for ref in ext_refs:
                ref_type = ref.get('referenceType', '')
                if 'swid' in ref_type.lower():
                    with_swid += 1
                    break
        
        with_any_identifier = sum(1 for p in packages 
                                  if any(ref.get('referenceType') in ['purl', 'cpe23Type', 'cpe22Type'] 
                                        for ref in p.get('externalRefs', [])))
        
        return {
            'with_purl': with_purl,
            'with_cpe': with_cpe,
            'with_swid': with_swid,
            'with_any_identifier': with_any_identifier,
            'purl_pct': round((with_purl / total * 100) if total > 0 else 0, 1),
            'cpe_pct': round((with_cpe / total * 100) if total > 0 else 0, 1),
            'swid_pct': round((with_swid / total * 100) if total > 0 else 0, 1),
            'any_identifier_pct': round((with_any_identifier / total * 100) if total > 0 else 0, 1)
        }

def check_provenance(data, format_type):
    """Check provenance requirements (supplier, manufacturer, creator)"""
    if format_type == 'CycloneDX':
        components = data.get('components', [])
        total = len(components)
        
        with_supplier = sum(1 for c in components if c.get('supplier'))
        with_manufacturer = sum(1 for c in components if c.get('manufacturer'))
        with_author = sum(1 for c in components if c.get('author'))
        
        # At least one provenance field
        with_any_provenance = sum(1 for c in components 
                                  if c.get('supplier') or c.get('manufacturer') or c.get('author'))
        
        return {
            'with_supplier': with_supplier,
            'with_manufacturer': with_manufacturer,
            'with_author': with_author,
            'with_any_provenance': with_any_provenance,
            'supplier_pct': round((with_supplier / total * 100) if total > 0 else 0, 1),
            'manufacturer_pct': round((with_manufacturer / total * 100) if total > 0 else 0, 1),
            'author_pct': round((with_author / total * 100) if total > 0 else 0, 1),
            'any_provenance_pct': round((with_any_provenance / total * 100) if total > 0 else 0, 1)
        }
    
    else:  # SPDX
        packages = data.get('packages', [])
        total = len(packages)
        
        with_supplier = sum(1 for p in packages 
                           if p.get('supplier') and p['supplier'] != 'NOASSERTION')
        with_originator = sum(1 for p in packages 
                             if p.get('originator') and p['originator'] != 'NOASSERTION')
        
        # At least one provenance field
        with_any_provenance = sum(1 for p in packages 
                                  if (p.get('supplier') and p['supplier'] != 'NOASSERTION') or 
                                     (p.get('originator') and p['originator'] != 'NOASSERTION'))
        
        return {
            'with_supplier': with_supplier,
            'with_originator': with_originator,
            'with_any_provenance': with_any_provenance,
            'supplier_pct': round((with_supplier / total * 100) if total > 0 else 0, 1),
            'originator_pct': round((with_originator / total * 100) if total > 0 else 0, 1),
            'any_provenance_pct': round((with_any_provenance / total * 100) if total > 0 else 0, 1)
        }

def check_dependency_graph(data, format_type):
    """Check dependency graph requirements"""
    if format_type == 'CycloneDX':
        dependencies = data.get('dependencies', [])
        components = data.get('components', [])
        
        has_dep_graph = len(dependencies) > 0
        dep_count = len(dependencies)
        
        # Check for scope indicators
        with_scope = sum(1 for c in components if c.get('scope'))
        
        return {
            'has_dependency_graph': has_dep_graph,
            'dependency_count': dep_count,
            'components_with_scope': with_scope,
            'scope_pct': round((with_scope / len(components) * 100) if len(components) > 0 else 0, 1)
        }
    
    else:  # SPDX
        relationships = data.get('relationships', [])
        
        # Count dependency relationships
        dep_relationships = [r for r in relationships 
                            if r.get('relationshipType') in ['DEPENDS_ON', 'DEPENDENCY_OF']]
        
        has_dep_graph = len(dep_relationships) > 0
        dep_count = len(dep_relationships)
        
        # Check for different relationship types (scope indicators)
        dev_deps = [r for r in relationships 
                   if r.get('relationshipType') == 'DEV_DEPENDENCY_OF']
        runtime_deps = [r for r in relationships 
                       if r.get('relationshipType') in ['DEPENDS_ON', 'RUNTIME_DEPENDENCY_OF']]
        
        return {
            'has_dependency_graph': has_dep_graph,
            'dependency_count': dep_count,
            'dev_dependency_count': len(dev_deps),
            'runtime_dependency_count': len(runtime_deps),
            'has_scope_distinction': len(dev_deps) > 0 or len(runtime_deps) > 0
        }

def check_completeness_indicators(data, format_type):
    """Check for completeness indicators (known unknowns)"""
    # This is typically not present in auto-generated SBOMs
    # We check for any explicit completeness documentation
    
    if format_type == 'CycloneDX':
        metadata = data.get('metadata', {})
        properties = metadata.get('properties', [])
        
        # Check for completeness-related properties
        completeness_props = [p for p in properties 
                             if 'complete' in p.get('name', '').lower() or 
                                'coverage' in p.get('name', '').lower()]
        
        has_completeness = len(completeness_props) > 0
        
        return {
            'has_completeness_indicators': has_completeness,
            'completeness_properties': len(completeness_props)
        }
    
    else:  # SPDX
        # Check document annotations or comments
        annotations = data.get('annotations', [])
        
        completeness_annotations = [a for a in annotations 
                                   if 'complete' in a.get('annotationComment', '').lower()]
        
        has_completeness = len(completeness_annotations) > 0
        
        return {
            'has_completeness_indicators': has_completeness,
            'completeness_annotations': len(completeness_annotations)
        }

def check_vulnerability_data(data, format_type):
    """Check vulnerability data requirements"""
    if format_type == 'CycloneDX':
        vulnerabilities = data.get('vulnerabilities', [])
        
        has_vuln_field = 'vulnerabilities' in data
        vuln_count = len(vulnerabilities)
        
        # Check for VEX references
        metadata = data.get('metadata', {})
        ext_refs = metadata.get('externalReferences', [])
        vex_refs = [r for r in ext_refs if 'vex' in r.get('type', '').lower()]
        
        return {
            'has_vulnerability_field': has_vuln_field,
            'vulnerability_count': vuln_count,
            'has_vex_references': len(vex_refs) > 0,
            'vex_reference_count': len(vex_refs)
        }
    
    else:  # SPDX
        # SPDX 2.3 doesn't have native vulnerability support
        # Check for external VEX/VDR references
        ext_refs = data.get('externalDocumentRefs', [])
        vex_refs = [r for r in ext_refs if 'vex' in r.get('externalDocumentId', '').lower()]
        
        return {
            'has_vulnerability_field': False,  # Not supported in SPDX 2.3
            'has_vex_references': len(vex_refs) > 0,
            'vex_reference_count': len(vex_refs)
        }

def check_cryptographic_integrity(data, format_type):
    """Check cryptographic hash requirements"""
    if format_type == 'CycloneDX':
        components = data.get('components', [])
        total = len(components)
        
        with_hashes = sum(1 for c in components if c.get('hashes'))
        
        # Check hash algorithms
        hash_algorithms = set()
        sha256_count = 0
        sha512_count = 0
        
        for c in components:
            if c.get('hashes'):
                for h in c['hashes']:
                    alg = h.get('alg', '').upper()
                    hash_algorithms.add(alg)
                    if 'SHA-256' in alg or 'SHA256' in alg:
                        sha256_count += 1
                    if 'SHA-512' in alg or 'SHA512' in alg:
                        sha512_count += 1
        
        return {
            'with_hashes': with_hashes,
            'hash_pct': round((with_hashes / total * 100) if total > 0 else 0, 1),
            'hash_algorithms': list(hash_algorithms),
            'with_sha256': sha256_count,
            'with_sha512': sha512_count,
            'sha256_pct': round((sha256_count / total * 100) if total > 0 else 0, 1),
            'sha512_pct': round((sha512_count / total * 100) if total > 0 else 0, 1),
            'meets_cisa_requirement': with_hashes > 0,
            'meets_bsi_requirement': sha512_count > 0
        }
    
    else:  # SPDX
        packages = data.get('packages', [])
        total = len(packages)
        
        with_checksums = sum(1 for p in packages if p.get('checksums'))
        
        # Check hash algorithms
        hash_algorithms = set()
        sha256_count = 0
        sha512_count = 0
        
        for p in packages:
            if p.get('checksums'):
                for cs in p['checksums']:
                    alg = cs.get('algorithm', '').upper()
                    hash_algorithms.add(alg)
                    if 'SHA256' in alg:
                        sha256_count += 1
                    if 'SHA512' in alg:
                        sha512_count += 1
        
        return {
            'with_hashes': with_checksums,
            'hash_pct': round((with_checksums / total * 100) if total > 0 else 0, 1),
            'hash_algorithms': list(hash_algorithms),
            'with_sha256': sha256_count,
            'with_sha512': sha512_count,
            'sha256_pct': round((sha256_count / total * 100) if total > 0 else 0, 1),
            'sha512_pct': round((sha512_count / total * 100) if total > 0 else 0, 1),
            'meets_cisa_requirement': with_checksums > 0,
            'meets_bsi_requirement': sha512_count > 0
        }

def check_sbom_authenticity(data, format_type):
    """Check SBOM digital signature requirements"""
    if format_type == 'CycloneDX':
        # Check for signature in metadata
        metadata = data.get('metadata', {})
        has_signature = 'signature' in metadata
        
        # Check for external signature references
        ext_refs = metadata.get('externalReferences', [])
        sig_refs = [r for r in ext_refs if 'signature' in r.get('type', '').lower()]
        
        return {
            'has_embedded_signature': has_signature,
            'has_signature_reference': len(sig_refs) > 0
        }
    
    else:  # SPDX
        # SPDX typically uses external signatures (e.g., .spdx.sig files)
        # Check annotations for signature info
        annotations = data.get('annotations', [])
        sig_annotations = [a for a in annotations 
                          if 'signature' in a.get('annotationComment', '').lower()]
        
        return {
            'has_embedded_signature': False,  # Not standard in SPDX
            'has_signature_reference': len(sig_annotations) > 0
        }

def analyze_sbom_compliance(file_path):
    """Comprehensive compliance check"""
    with open(file_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    # Detect format
    if 'bomFormat' in data and data['bomFormat'] == 'CycloneDX':
        format_type = 'CycloneDX'
    elif 'spdxVersion' in data:
        format_type = 'SPDX'
    else:
        raise ValueError(f"Unknown SBOM format in {file_path}")
    
    results = {
        'file': file_path,
        'format': format_type,
        'metadata': check_sbom_metadata(data, format_type),
        'component_identity': check_component_identity(data, format_type),
        'unique_identifiers': check_unique_identifiers(data, format_type),
        'provenance': check_provenance(data, format_type),
        'dependency_graph': check_dependency_graph(data, format_type),
        'completeness': check_completeness_indicators(data, format_type),
        'vulnerability': check_vulnerability_data(data, format_type),
        'cryptographic_integrity': check_cryptographic_integrity(data, format_type),
        'authenticity': check_sbom_authenticity(data, format_type)
    }
    
    return results

def print_compliance_report(results):
    """Print detailed compliance report"""
    print(f"\n{'='*80}")
    print(f"COMPLIANCE REPORT: {results['file']}")
    print(f"Format: {results['format']}")
    print(f"{'='*80}\n")
    
    # 1. SBOM Metadata
    print("1. SBOM METADATA")
    print(f"   ✓ Timestamp: {results['metadata']['has_timestamp']}")
    print(f"   ✓ Creator: {results['metadata']['has_creator']}")
    print(f"   ✓ Tool Info: {results['metadata']['has_tool_info']} ({results['metadata']['tool_name']})")
    
    # 2. Component Identity
    print("\n2. COMPONENT IDENTITY")
    ci = results['component_identity']
    print(f"   Total Components: {ci['total_components']}")
    print(f"   ✓ Name: {ci['name_pct']}%")
    print(f"   ✓ Version: {ci['version_pct']}%")
    print(f"   ✓ Type: {ci['type_pct']}%" if ci['type_pct'] > 0 else "   ✗ Type: Not applicable (SPDX)")
    print(f"   ✓ Complete Identity (Name+Version): {ci['complete_identity_pct']}%")
    
    # 3. Unique Identifiers
    print("\n3. UNIQUE IDENTIFIERS")
    ui = results['unique_identifiers']
    print(f"   ✓ PURL: {ui['purl_pct']}%")
    print(f"   ✓ CPE: {ui['cpe_pct']}%")
    print(f"   ✓ SWID: {ui['swid_pct']}%")
    print(f"   ✓ Any Identifier: {ui['any_identifier_pct']}%")
    
    # 4. Provenance
    print("\n4. PROVENANCE")
    prov = results['provenance']
    if results['format'] == 'CycloneDX':
        print(f"   ✓ Supplier: {prov['supplier_pct']}%")
        print(f"   ✓ Manufacturer: {prov['manufacturer_pct']}%")
        print(f"   ✓ Author: {prov['author_pct']}%")
    else:
        print(f"   ✓ Supplier: {prov['supplier_pct']}%")
        print(f"   ✓ Originator: {prov['originator_pct']}%")
    print(f"   ✓ Any Provenance: {prov['any_provenance_pct']}%")
    
    # 5. Dependency Graph
    print("\n5. DEPENDENCY GRAPH")
    dep = results['dependency_graph']
    print(f"   ✓ Has Dependency Graph: {dep['has_dependency_graph']}")
    print(f"   Dependency Count: {dep['dependency_count']}")
    if results['format'] == 'CycloneDX':
        print(f"   ✓ Scope Indicators: {dep['scope_pct']}%")
    else:
        print(f"   ✓ Scope Distinction: {dep['has_scope_distinction']}")
    
    # 6. Completeness Indicators
    print("\n6. COMPLETENESS INDICATORS")
    comp = results['completeness']
    print(f"   ✓ Has Completeness Indicators: {comp['has_completeness_indicators']}")
    
    # 7. Vulnerability Data
    print("\n7. VULNERABILITY DATA")
    vuln = results['vulnerability']
    print(f"   ✓ Has Vulnerability Field: {vuln['has_vulnerability_field']}")
    if vuln['has_vulnerability_field']:
        print(f"   Vulnerability Count: {vuln['vulnerability_count']}")
    print(f"   ✓ Has VEX References: {vuln['has_vex_references']}")
    
    # 8. Cryptographic Integrity
    print("\n8. CRYPTOGRAPHIC INTEGRITY")
    crypto = results['cryptographic_integrity']
    print(f"   ✓ Hash Coverage: {crypto['hash_pct']}%")
    print(f"   Hash Algorithms: {', '.join(crypto['hash_algorithms']) if crypto['hash_algorithms'] else 'None'}")
    print(f"   ✓ SHA-256: {crypto['sha256_pct']}%")
    print(f"   ✓ SHA-512: {crypto['sha512_pct']}%")
    print(f"   Meets CISA Requirement: {crypto['meets_cisa_requirement']}")
    print(f"   Meets BSI Requirement: {crypto['meets_bsi_requirement']}")
    
    # 9. SBOM Authenticity
    print("\n9. SBOM AUTHENTICITY")
    auth = results['authenticity']
    print(f"   ✓ Has Embedded Signature: {auth['has_embedded_signature']}")
    print(f"   ✓ Has Signature Reference: {auth['has_signature_reference']}")
    
    print(f"\n{'='*80}\n")

# Main execution
if __name__ == "__main__":
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python check_requirements.py <sbom-file>")
        print("Example: python check_requirements.py axios-syft-cyclonedx.json")
        sys.exit(1)
    
    file_path = sys.argv[1]
    
    if not Path(file_path).exists():
        print(f"Error: File {file_path} not found")
        sys.exit(1)
    
    results = analyze_sbom_compliance(file_path)
    print_compliance_report(results)