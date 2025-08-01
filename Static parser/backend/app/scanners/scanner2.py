from typing import List, Dict

def scan(java_code: str) -> List[Dict]:
    vulnerabilities = []
    corrected_lines = java_code.split('\n')

    for i, line in enumerate(corrected_lines):
        stripped = line.strip()

        # 1. Detect hardcoded key
        key_types = ["String", "byte[]", "char[]", "PrivateKey", "SecretKey"]
        for key_type in key_types:
            if key_type in stripped and '=' in stripped:
                parts = stripped.split('=')
                if len(parts) >= 2:
                    left_part = parts[0].strip()
                    right_part = '='.join(parts[1:]).strip().rstrip(';')
                    if left_part.startswith(key_type):
                        var_name = left_part[len(key_type):].strip()
                        if (right_part.startswith('"') and right_part.endswith('"')) or \
                           (right_part.startswith("'") and right_part.endswith("'")):
                            val = right_part[1:-1]
                            if len(val) >= 10:
                                # Replace with environment variable line
                                replacement = f'{key_type} {var_name} = System.getenv("{var_name.upper()}_KEY");'
                                vulnerabilities.append({
                                    "line_number": i + 1,
                                    "code": line.strip(),
                                    "description": "Hardcoded cryptographic key detected",
                                    "recommendation": "Store keys in secure storage like environment variables or key management systems",
                                    "corrected_code": "\n".join(
                                        corrected_lines[:i] + [replacement] + corrected_lines[i+1:]
                                    )
                                })
                                corrected_lines[i] = replacement
                                break  # skip other types after match

        # 2. Detect getBytes("hardcoded")
        if ".getBytes(" in stripped:
            start = stripped.find(".getBytes(")
            end = stripped.find(")", start)
            if start != -1 and end != -1:
                content = stripped[start + 10:end].strip()
                if (content.startswith('"') and content.endswith('"')) or \
                   (content.startswith("'") and content.endswith("'")):
                    val = content[1:-1]
                    if len(val) >= 10:
                        replacement = stripped[:start] + 'secureKey.getBytes()  // Replace with securely generated key' + stripped[end+1:]
                        vulnerabilities.append({
                            "line_number": i + 1,
                            "code": line.strip(),
                            "description": "Potential hardcoded key material in getBytes()",
                            "recommendation": "Use secure key generation instead of hardcoded values",
                            "corrected_code": "\n".join(
                                corrected_lines[:i] + [replacement] + corrected_lines[i+1:]
                            )
                        })
                        corrected_lines[i] = replacement

    return vulnerabilities
