from typing import List, Dict

def scan(java_code: str) -> List[Dict]:
    vulnerabilities = []
    corrected_code = java_code
    lines = java_code.split('\n')

    cert_var_names = set()
    verified_certs = set()
    public_keys_used = []

    # Phase 1: Collect certificate variable names from variable declarations and method parameters
    for line in lines:
        tokens = line.replace('(', ' ').replace(')', ' ').replace(',', ' ').replace('=', ' ').split()
        if 'X509Certificate' in tokens:
            idx = tokens.index('X509Certificate')
            if idx + 1 < len(tokens):
                varname = tokens[idx + 1].strip(';')
                cert_var_names.add(varname)

    # Phase 2: Track usages of .verify() and .getPublicKey()
    for line_num, line in enumerate(lines, 1):
        for cert_var in cert_var_names:
            if f"{cert_var}.verify(" in line:
                verified_certs.add(cert_var)
            if f"{cert_var}.getPublicKey()" in line:
                public_keys_used.append({
                    "cert_var": cert_var,
                    "line_number": line_num,
                    "code": line.strip()
                })

    # Phase 3: Identify vulnerabilities
        # Phase 3: Identify vulnerabilities
    for pk_use in public_keys_used:
        cert_var = pk_use["cert_var"]
        if cert_var not in verified_certs:
            recommendation = f"Always call `{cert_var}.verify(issuerPublicKey)` before using its public key to validate a signature."
            corrected = lines.copy()

            # insert after current line to preserve reported line number
            insert_line = pk_use["line_number"]
            corrected.insert(insert_line, f'{cert_var}.verify(issuerPublicKey);  // <-- Ensure certificate is verified before use')

            vulnerabilities.append({
                "line_number": pk_use["line_number"],  # accurate now
                "code": pk_use["code"],
                "description": f"Using `{cert_var}.getPublicKey()` without verifying the certificate first",
                "recommendation": recommendation,
                "corrected_code": "\n".join(corrected)
            })


    return vulnerabilities
