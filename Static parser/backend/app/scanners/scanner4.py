from typing import List, Dict

def scan(java_code: str) -> List[Dict]:
    vulnerabilities = []
    lines = java_code.split('\n')
    corrected_lines = lines.copy()

    for line_num, line in enumerate(lines):
        stripped = line.strip()

        # 1. Detect predictable BigInteger (e.g., new BigInteger("12345"))
        if 'new BigInteger' in stripped and '"' in stripped and '(' in stripped:
            open_paren = stripped.find('(')
            inside = stripped[open_paren + 1:].split(')')[0].strip()
            if inside.startswith('"') and inside.endswith('"'):
                # Replace it
                corrected_line = line.replace(
                    stripped[open_paren:open_paren + len(inside) + 2],
                    '(130, new SecureRandom())'
                )
                corrected_lines[line_num] = corrected_line
                vulnerabilities.append({
                    "line_number": line_num + 1,
                    "code": stripped,
                    "description": "Predictable nonce value detected",
                    "recommendation": "Use SecureRandom for cryptographic nonces",
                    "corrected_code": "\n".join(corrected_lines)
                })

        # 2. Detect new Random(...)
        if 'new Random(' in stripped:
            corrected_line = line.replace('new Random(', 'new SecureRandom(')
            corrected_lines[line_num] = corrected_line
            vulnerabilities.append({
                "line_number": line_num + 1,
                "code": stripped,
                "description": "Insecure PRNG (Random) used for cryptographic operations",
                "recommendation": "Use SecureRandom instead of Random for cryptographic operations",
                "corrected_code": "\n".join(corrected_lines)
            })

        # 3. Detect nextInt()
        if '.nextInt()' in stripped:
            vulnerabilities.append({
                "line_number": line_num + 1,
                "code": stripped,
                "description": "Potential use of insecure random values",
                "recommendation": "Use SecureRandom for cryptographic operations",
                "corrected_code": "\n".join(corrected_lines)
            })

    return vulnerabilities
