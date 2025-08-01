from typing import List, Dict

def scan(java_code: str) -> List[Dict]:
    vulnerabilities = []
    lines = java_code.split('\n')
    corrected_lines = lines.copy()

    signature_objects = set()
    verify_calls = []
    update_calls = []

    for line_num, line in enumerate(lines, 1):
        stripped = line.strip()

        # Detect Signature object creation (e.g., Signature sig = Signature.getInstance(...))
        if "Signature" in stripped and "=" in stripped and "getInstance" in stripped:
            parts = stripped.split('=')
            left = parts[0].strip()
            if left.startswith("Signature"):
                obj_name = left.replace("Signature", "").strip()
                if obj_name:
                    signature_objects.add(obj_name)

        # For each known signature object, track update() and verify() calls
        for obj in signature_objects:
            if f"{obj}.update(" in stripped:
                update_calls.append({
                    'line': line_num,
                    'object': obj
                })
            if f"{obj}.verify(" in stripped:
                verify_calls.append({
                    'line': line_num,
                    'code': stripped,
                    'object': obj
                })

    for verify in verify_calls:
        line_num = verify['line']
        obj = verify['object']
        original_line = lines[line_num - 1]

        # Check if update was called before this verify
        has_update = any(u['object'] == obj and u['line'] < line_num for u in update_calls)

        # Check if verify result is checked
        stripped = original_line.strip()
        used_properly = (
            stripped.startswith("if") and f"{obj}.verify(" in stripped
        ) or (
            "boolean" in stripped and "=" in stripped and f"{obj}.verify(" in stripped
        )

        corrected_block = []
        if not has_update:
            corrected_block.append(f"{obj}.update(data);  // Inserted update before verify")

        if not used_properly:
            corrected_block.append(f"if ({obj}.verify(signature)) {{")
            corrected_block.append('    System.out.println("Signature verified");')
            corrected_block.append('} else {')
            corrected_block.append('    System.out.println("Signature failed");')
            corrected_block.append('}')
        else:
            corrected_block.append(original_line)

        # Apply fix to corrected_lines
        if not has_update and not used_properly:
            corrected_lines[line_num - 1] = "\n".join(corrected_block)
        elif not has_update:
            corrected_lines.insert(line_num - 1, f"{obj}.update(data);  // Inserted update before verify")
        elif not used_properly:
            corrected_lines[line_num - 1] = "\n".join(corrected_block)

        # Record vulnerabilities
        if not has_update:
            vulnerabilities.append({
                "line_number": line_num,
                "code": original_line.strip(),
                "description": "verify() called without corresponding update()",
                "recommendation": "Always call update() with the signed data before verify()",
                "corrected_code": "\n".join(corrected_lines)
            })
        if not used_properly:
            vulnerabilities.append({
                "line_number": line_num,
                "code": original_line.strip(),
                "description": "Signature verification result not checked",
                "recommendation": "Always check the boolean result of verify() methods",
                "corrected_code": "\n".join(corrected_lines)
            })

    return vulnerabilities
