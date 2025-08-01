import re
from typing import List, Dict

def scan(java_code: str) -> List[Dict]:
    vulnerabilities = []
    
    # The crypto exceptions we care about
    crypto_exceptions = [
        "SignatureException",
        "InvalidKeyException",
        "NoSuchAlgorithmException",
        "KeyStoreException"
    ]
    
    # Pattern to match empty catch blocks
    pattern = re.compile(
        r'catch\s*\(\s*(' + '|'.join(crypto_exceptions) + r')\s+\w+\s*\)\s*\{[\s]*\}',
        re.IGNORECASE
    )
    
    # Split code into lines and check each one
    for line_num, line in enumerate(java_code.split('\n'), 1):
        if pattern.search(line.strip()):
            # Find which exception was caught
            exception_match = re.search('|'.join(crypto_exceptions), line, re.IGNORECASE)
            exception_type = exception_match.group(0) if exception_match else "cryptographic exception"
            
            # Create the corrected version
            indent = ' ' * (len(line) - len(line.lstrip()))
            corrected = (
                f"{indent}catch ({exception_type} e) {{\n"
                f"{indent}    // TODO: Handle exception properly\n"
                f"{indent}    throw new RuntimeException(\"Security error\", e);\n"
                f"{indent}}}"
            )
            
            vulnerabilities.append({
                "line_number": line_num,
                "code": line.strip(),
                "description": f"Empty catch block for {exception_type} detected",
                "recommendation": "Never silently ignore cryptographic exceptions",
                "corrected_code": corrected
            })
    
    return vulnerabilities