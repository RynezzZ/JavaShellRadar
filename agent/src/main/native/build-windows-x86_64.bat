@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
set "JDK_HOME=%JAVA_HOME%"
if "%JDK_HOME%"=="" set "JDK_HOME=C:\Program Files\Java\java8"
set "OUT_DIR=%SCRIPT_DIR%..\resources\native\windows-x86_64"
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1

cl /nologo /O2 /W4 /LD /MT ^
  /I"%JDK_HOME%\include" ^
  /I"%JDK_HOME%\include\win32" ^
  "%SCRIPT_DIR%jsk_jvmti_probe.c" ^
  /Fe:"%OUT_DIR%\jsk_jvmti_probe.dll" ^
  /Fo:"%TEMP%\jsk_jvmti_probe.obj" ^
  /link /IMPLIB:"%TEMP%\jsk_jvmti_probe.lib" /EXPORT:JNI_OnLoad /EXPORT:JNI_OnUnload
if errorlevel 1 exit /b 1

del /q "%TEMP%\jsk_jvmti_probe.obj" "%TEMP%\jsk_jvmti_probe.lib" "%TEMP%\jsk_jvmti_probe.exp" 2>nul
echo Built %OUT_DIR%\jsk_jvmti_probe.dll
