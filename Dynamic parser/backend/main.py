from fastapi import FastAPI, UploadFile, File, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
import shutil
import subprocess
import os

app = FastAPI()
templates = Jinja2Templates(directory="backend/templates")

# Constants
UPLOAD_FOLDER = "backend/uploads"
AGENT_JAR = "WeakHashAgent.jar"
JAVAC = "javac"
JAVA = "java"
LOG_FILE = "backend/runtime_log.txt"

# Ensure upload folder exists
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# ------------------------------
# Route 1: HTML Upload Form
# ------------------------------
@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})

# ------------------------------
# Route 2: Handle Upload (HTML)
# ------------------------------
@app.post("/upload", response_class=HTMLResponse)
async def upload(request: Request, file: UploadFile = File(...)):
    filename = os.path.join(UPLOAD_FOLDER, file.filename)

    # Save uploaded file
    with open(filename, "wb") as f:
        shutil.copyfileobj(file.file, f)

    # Compile the Java file
    compile_cmd = [JAVAC, filename]
    subprocess.run(compile_cmd, capture_output=True)

    # Extract class name
    class_name = file.filename.replace(".java", "")
    classpath = f"{UPLOAD_FOLDER};lib/javassist-3.28.0-GA.jar"
    run_cmd = [
        JAVA,
        f"-javaagent:{AGENT_JAR}",
        "-cp", classpath,
        class_name
    ]

    # Clear previous log
    open(LOG_FILE, "w").close()

    # Run Java with agent
    with open(LOG_FILE, "a") as log:
        subprocess.run(run_cmd, stdout=log, stderr=log)

    # Read scan output
    with open(LOG_FILE, "r") as f:
        output = f.read()

    return templates.TemplateResponse("index.html", {"request": request, "result": output})

# ------------------------------
# Route 3: Upload via API (Swagger)
# ------------------------------
@app.post("/upload_api")
async def upload_api(file: UploadFile = File(...)):
    filename = os.path.join(UPLOAD_FOLDER, file.filename)

    # Save uploaded file
    with open(filename, "wb") as f:
        shutil.copyfileobj(file.file, f)

    # Compile Java file
    compile_cmd = [JAVAC, filename]
    compile_result = subprocess.run(compile_cmd, capture_output=True, text=True)

    if compile_result.returncode != 0:
        return JSONResponse(
            status_code=400,
            content={"error": "Java compilation failed", "details": compile_result.stderr}
        )

    # Extract class name
    class_name = file.filename.replace(".java", "")
    classpath = f"{UPLOAD_FOLDER};lib/javassist-3.28.0-GA.jar"
    run_cmd = [
        JAVA,
        f"-javaagent:{AGENT_JAR}",
        "-cp", classpath,
        class_name
    ]

    # Clear log file
    open(LOG_FILE, "w").close()

    # Run with agent
    with open(LOG_FILE, "a") as log:
        subprocess.run(run_cmd, stdout=log, stderr=log)

    # Read and parse log
    with open(LOG_FILE, "r") as f:
        content = f.read().split("[WARNING]")

    results = []
    for block in content[1:]:
        lines = block.strip().splitlines()
        result = {
            "type": lines[0].strip() if len(lines) > 0 else "",
            "location": lines[1].replace("At: ", "").strip() if len(lines) > 1 else "",
            "vulnerable_code": lines[2].replace("Vulnerable Code: ", "").strip() if len(lines) > 2 else "",
            "corrected_code": lines[3].replace("Corrected Code: ", "").strip() if len(lines) > 3 else "",
            "mitigation": lines[-1].replace("Mitigation: ", "").strip() if "Mitigation" in lines[-1] else ""
        }
        results.append(result)

    return results
