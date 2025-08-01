# astnode.py

import re

class ASTNode:
    def __init__(self, type_, value=None, lineno=None):
        self.type = type_
        self.value = value
        self.lineno = lineno
        self.children = []

    def add_child(self, child_node):
        self.children.append(child_node)

    def __repr__(self):
        return f"ASTNode(type={self.type}, value={self.value}, lineno={self.lineno})"

def build_java_ast(lines):
    root = ASTNode("Root")
    for lineno, line in enumerate(lines, start=1):
        line = line.strip()

        if "MessageDigest.getInstance" in line:
            node = ASTNode("WeakHashCall", line, lineno)
        elif "Signature.getInstance" in line:
            node = ASTNode("SignatureAlgorithmCall", line, lineno)
        elif re.search(r'(String|byte\s*\[\]|char\s*\[\]|PrivateKey|SecretKey)\s+\w*\s*=\s*["\'][^"\']{10,}["\']', line):
            node = ASTNode("HardcodedKey", line, lineno)
        elif re.search(r'\.getBytes\s*\(\s*["\'][^"\']{10,}["\']\s*\)', line):
            node = ASTNode("KeyInGetBytes", line, lineno)
        else:
            node = ASTNode("CodeLine", line, lineno)

        root.add_child(node)
    return root
