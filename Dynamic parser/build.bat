@echo off
REM Build the Java Agent (WeakHashAgent.jar)

echo [*] Cleaning old classes...
del /s /q src\*.class >nul 2>&1

echo [*] Compiling Java source files...
javac -cp lib\javassist-3.28.0-GA.jar -d src src\WeakHashAgent.java src\WeakHashTransformer.java

if errorlevel 1 (
    echo [!] Compilation failed. Check your source files.
    pause
    exit /b
)

echo [*] Creating JAR file...
jar cfm WeakHashAgent.jar manifest.mf -C src .

if exist WeakHashAgent.jar (
    echo [✓] Build successful: WeakHashAgent.jar created.
) else (
    echo [!] Build failed.
)

pause
