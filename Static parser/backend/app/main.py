from fastapi import FastAPI, UploadFile, File, HTTPException, Form
from fastapi.middleware.cors import CORSMiddleware
from typing import List
from pathlib import Path
import importlib
import zipfile
import io

from .models import Vulnerability, ScanResult

app = FastAPI(title="Digital Signature Vulnerability Scanner")

# Allow CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load all scanners from scanners/ directory
SCANNERS = []
scanners_dir = Path(__file__).parent / "scanners"
for scanner_file in scanners_dir.glob("scanner*.py"):
    module_name = f"app.scanners.{scanner_file.stem}"
    module = importlib.import_module(module_name)
    SCANNERS.append(module)


@app.post("/scan", response_model=List[ScanResult])
async def scan_files(
    files: List[UploadFile] = File(default=None),
    text: str = Form(default=None)
):
    if not files and not text:
        raise HTTPException(status_code=400, detail="Provide at least one Java file, zip archive, or raw text input.")

    scan_results = []

    # Case 1: Raw pasted Java code
    if text:
        result = await process_code("pasted_input.java", text)
        scan_results.append(result)

    # Case 2: Uploaded files (.java or .zip)
    if files:
        for file in files:
            filename = file.filename
            if filename.endswith(".java"):
                content = await file.read()
                java_code = content.decode("utf-8")
                result = await process_code(filename, java_code)
                scan_results.append(result)

            elif filename.endswith(".zip"):
                zip_data = await file.read()
                with zipfile.ZipFile(io.BytesIO(zip_data)) as zip_file:
                    for name in zip_file.namelist():
                        if name.endswith(".java"):
                            java_code = zip_file.read(name).decode("utf-8")
                            result = await process_code(name, java_code)
                            scan_results.append(result)
            else:
                raise HTTPException(status_code=400, detail=f"Unsupported file format: {filename}")

    return scan_results


async def process_code(filename: str, java_code: str) -> ScanResult:
    current_code = java_code
    all_vulnerabilities = []

    for scanner in SCANNERS:
        scanner_name = scanner.__name__.split('.')[-1]
        try:
            vulnerabilities = scanner.scan(current_code)
            if vulnerabilities:
                current_code = vulnerabilities[0]['corrected_code']
            for vuln in vulnerabilities:
                all_vulnerabilities.append(Vulnerability(
                    scanner=scanner_name,
                    line_number=vuln['line_number'],
                    code=vuln['code'],
                    description=vuln['description'],
                    recommendation=vuln['recommendation'],
                    corrected_code=vuln['corrected_code']
                ))
        except Exception as e:
            print(f"[ERROR] {scanner_name}: {e}")
            continue

    return ScanResult(
        filename=filename,
        vulnerabilities=all_vulnerabilities,
        total_vulnerabilities=len(all_vulnerabilities),
        corrected_code=current_code
    )


@app.get("/health")
def health_check():
    return {"status": "healthy"}
