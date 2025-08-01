from typing import List, Dict

def scan(java_code: str) -> List[Dict]:
    vulnerabilities = []
    lines = java_code.split('\n')
    corrected_lines = lines.copy()
    in_trust_manager = False

    for i, line in enumerate(lines):
        stripped = line.strip()

        # Detect Custom TrustManager (simplified check)
        if "X509TrustManager" in stripped:
            in_trust_manager = True
            vulnerabilities.append({
                "line_number": i + 1,
                "code": stripped,
                "description": 'Custom TrustManager implementation detected',
                "recommendation": 'Implement proper certificate validation in checkServerTrusted/checkClientTrusted methods',
                "corrected_code": "\n".join(corrected_lines)
            })

        # Detect empty checkClientTrusted method
        if in_trust_manager and "public void checkClientTrusted" in stripped and stripped.endswith("{}"):
            corrected_lines[i] = line.replace("{}", "{\n    // TODO: validate client certificate chain\n}")
            vulnerabilities.append({
                "line_number": i + 1,
                "code": stripped,
                "description": 'Empty checkClientTrusted method in TrustManager implementation',
                "recommendation": 'Implement proper certificate chain validation',
                "corrected_code": "\n".join(corrected_lines)
            })

        # Detect empty checkServerTrusted method
        if in_trust_manager and "public void checkServerTrusted" in stripped and stripped.endswith("{}"):
            corrected_lines[i] = line.replace("{}", "{\n    // TODO: validate server certificate chain\n}")
            vulnerabilities.append({
                "line_number": i + 1,
                "code": stripped,
                "description": 'Empty checkServerTrusted method in TrustManager implementation',
                "recommendation": 'Implement proper certificate chain validation',
                "corrected_code": "\n".join(corrected_lines)
            })

    return vulnerabilities
