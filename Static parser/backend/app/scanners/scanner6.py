from typing import List, Dict

def scan(java_code: str) -> List[Dict]:
    vulnerabilities = []
    lines = java_code.split('\n')
    corrected_lines = lines.copy()

    # Obsolete algorithms and their secure replacements
    obsolete_algorithms = {
        'NONEwithRSA': 'SHA256withRSA',
        'NONEwithDSA': 'SHA256withDSA',
        'NONEwithECDSA': 'SHA256withECDSA',
        'MD2withRSA': 'SHA256withRSA',
        'MD5withRSA': 'SHA256withRSA',
        'SHA1withRSA': 'SHA256withRSA',
        'SHA1withDSA': 'SHA256withDSA',
        'SHA1withECDSA': 'SHA256withECDSA'
    }

    for line_num, line in enumerate(lines):
        stripped = line.strip()

        # Check if Signature.getInstance is called
        if 'Signature.getInstance' in stripped:
            start = stripped.find('Signature.getInstance')
            paren_start = stripped.find('(', start)
            paren_end = stripped.find(')', paren_start)

            if paren_start != -1 and paren_end != -1:
                arg_string = stripped[paren_start+1:paren_end].strip()
                # Remove surrounding quotes and spaces
                if arg_string.startswith(("\"", "'")) and arg_string.endswith(("\"", "'")):
                    algo = arg_string[1:-1].strip()

                    if algo in obsolete_algorithms:
                        secure_algo = obsolete_algorithms[algo]
                        corrected_line = line.replace(algo, secure_algo)
                        corrected_lines[line_num] = corrected_line

                        vulnerabilities.append({
                            "line_number": line_num + 1,
                            "code": line.strip(),
                            "description": f"Obsolete signature algorithm detected: {algo}",
                            "recommendation": f"Use {secure_algo} instead",
                            "corrected_code": "\n".join(corrected_lines)
                        })

    return vulnerabilities
