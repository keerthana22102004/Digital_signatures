from pydantic import BaseModel
from typing import List

class Vulnerability(BaseModel):
    scanner: str
    line_number: int
    code: str
    description: str
    recommendation: str
    corrected_code: str = ""

class ScanResult(BaseModel):
    filename: str
    vulnerabilities: List[Vulnerability]
    total_vulnerabilities: int
    corrected_code: str = ""
