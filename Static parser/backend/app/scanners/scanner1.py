from typing import List, Dict

def scan(java_code: str) -> List[Dict]:
    vulnerabilities = []
    lines = java_code.split('\n')
    corrected_lines = lines.copy()

    weak_hash_patterns = {
        'MD2': {
            'trigger': 'MessageDigest.getInstance("MD2")',
            'description': 'MD2 is obsolete and insecure.',
            'replacement': 'MessageDigest.getInstance("SHA-256")'
        },
        'MD4': {
            'trigger': 'MessageDigest.getInstance("MD4")',
            'description': 'MD4 is obsolete and insecure.',
            'replacement': 'MessageDigest.getInstance("SHA-256")'
        },
        'MD5': {
            'trigger': 'MessageDigest.getInstance("MD5")',
            'description': 'MD5 is cryptographically broken and unsuitable.',
            'replacement': 'MessageDigest.getInstance("SHA-256")'
        },
        'SHA1': {
            'trigger': 'MessageDigest.getInstance("SHA1")',
            'description': 'SHA-1 is considered weak due to collision attacks.',
            'replacement': 'MessageDigest.getInstance("SHA-256")'
        },
        'SHA1withRSA': {
            'trigger': 'Signature.getInstance("SHA1withRSA")',
            'description': 'SHA1withRSA is vulnerable; use SHA256withRSA.',
            'replacement': 'Signature.getInstance("SHA256withRSA")'
        },
        'MD5withRSA': {
            'trigger': 'Signature.getInstance("MD5withRSA")',
            'description': 'MD5withRSA is insecure; use SHA256withRSA.',
            'replacement': 'Signature.getInstance("SHA256withRSA")'
        },
        'DES': {
            'trigger': 'Cipher.getInstance("DES")',  # Allow variants like DES/ECB
            'description': 'DES is insecure due to short key length.',
            'replacement': 'Cipher.getInstance("AES/GCM/NoPadding")'
        },
        'RC2': {
            'trigger': 'Cipher.getInstance("RC2")',
            'description': 'RC2 is outdated and weak.',
            'replacement': 'Cipher.getInstance("AES/GCM/NoPadding")'
        },
        'RC4': {
            'trigger': 'Cipher.getInstance("RC4")',
            'description': 'RC4 is broken and should not be used.',
            'replacement': 'Cipher.getInstance("AES/GCM/NoPadding")'
        },
        'Blowfish': {
            'trigger': 'Cipher.getInstance("Blowfish")',
            'description': 'Blowfish is outdated and has weaknesses.',
            'replacement': 'Cipher.getInstance("AES/GCM/NoPadding")'
        },
        'ECB mode': {
            'trigger': 'Cipher.getInstance("AES/ECB',
            'description': 'ECB mode is insecure as it reveals patterns.',
            'replacement': 'Cipher.getInstance("AES/GCM/NoPadding")'
        },
        'HmacMD5': {
            'trigger': 'Mac.getInstance("HmacMD5")',
            'description': 'HmacMD5 is insecure due to MD5 vulnerabilities.',
            'replacement': 'Mac.getInstance("HmacSHA256")'
        },
        'HmacSHA1': {
            'trigger': 'Mac.getInstance("HmacSHA1")',
            'description': 'HmacSHA1 is weak due to SHA-1 vulnerabilities.',
            'replacement': 'Mac.getInstance("HmacSHA256")'
        },
        'SHA1PRNG': {
            'trigger': 'SecureRandom.getInstance("SHA1PRNG")',
            'description': 'SHA1PRNG is not considered secure.',
            'replacement': 'SecureRandom.getInstanceStrong()'
        },
        'KeyGen-DES': {
            'trigger': 'KeyGenerator.getInstance("DES")',
            'description': 'DES key generation is insecure.',
            'replacement': 'KeyGenerator.getInstance("AES")'
        },
        'KeyGen-RC4': {
            'trigger': 'KeyGenerator.getInstance("RC4")',
            'description': 'RC4 key generation is insecure.',
            'replacement': 'KeyGenerator.getInstance("AES")'
        }
    }

    for line_num, line in enumerate(lines, 1):
        for algo, data in weak_hash_patterns.items():
            if data['trigger'] in line:
                corrected_line = line.replace(data['trigger'], data['replacement'])
                corrected_lines[line_num - 1] = corrected_line
                vulnerabilities.append({
                    "line_number": line_num,
                    "code": line.strip(),
                    "description": f"Weak crypto algorithm detected: {algo}. {data['description']}",
                    "recommendation": f"Use: {data['replacement']}"
                })

    corrected_code = "\n".join(corrected_lines)
    for v in vulnerabilities:
        v["corrected_code"] = corrected_code

    return vulnerabilities
