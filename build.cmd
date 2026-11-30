@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
set OPT=/nologo /codepage:65001 /optimize+ /platform:x64
set SND=/resource:src\Sound\notify.wav,TcpWire.notify.wav /resource:src\Sound\ask.wav,TcpWire.ask.wav


"%CSC%" %OPT% /r:System.Management.dll /resource:help.txt,TcpWire.help.txt %SND% /win32icon:app.ico /win32manifest:app.manifest /out:TcpWire.exe /recurse:src\*.cs || exit /b 1
echo TcpWire.exe собран.
