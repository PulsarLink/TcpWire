@echo off
chcp 65001 >nul
rem TcpWire 4.2: собирает TcpWire.exe и проверки, затем запускает проверки.
rem Компилятор — тот, что есть в любой Windows с .NET Framework 4.8; ставить ничего не нужно.
rem   build.cmd        — собрать всё и прогнать проверки (несколько минут)
rem   build.cmd fast   — только TcpWire.exe
rem   build.cmd tun    — TcpWire.exe и проверка настоящего адаптера (запускать от администратора, рядом wintun.dll)
setlocal
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
set OPT=/nologo /codepage:65001 /optimize+ /platform:x64
set SND=/resource:src\Sound\notify.wav,TcpWire.notify.wav /resource:src\Sound\ask.wav,TcpWire.ask.wav


"%CSC%" %OPT% /r:System.Management.dll /resource:help.txt,TcpWire.help.txt %SND% /win32icon:app.ico /win32manifest:app.manifest /out:TcpWire.exe /recurse:src\*.cs || goto fail
echo TcpWire.exe собран.
if /i "%~1"=="fast" exit /b 0
if /i "%~1"=="tun" (
  "%CSC%" %OPT% /r:System.Management.dll /out:tunbench.exe src\Core\*.cs src\Tun\*.cs test\Harness.cs test\TunBench.cs || goto fail
  tunbench.exe || goto fail
  exit /b 0
)

"%CSC%" %OPT% /out:coretest.exe src\Core\*.cs test\Harness.cs test\CoreTest.cs || goto fail
"%CSC%" %OPT% /out:edittest.exe src\Core\*.cs src\Ui\Edit.cs test\Harness.cs test\EditTest.cs || goto fail
"%CSC%" %OPT% /out:painttest.exe src\Core\*.cs src\Ui\FastPaint.cs test\Harness.cs test\PaintTest.cs || goto fail
"%CSC%" %OPT% %SND% /out:soundtest.exe src\Core\*.cs src\Sound\*.cs test\Harness.cs test\SoundTest.cs || goto fail
"%CSC%" %OPT% /out:cryptotest.exe src\Core\*.cs src\Crypto\*.cs test\Harness.cs test\CryptoTest.cs || goto fail
"%CSC%" %OPT% /out:linkbench.exe src\Core\*.cs src\Crypto\*.cs src\Links\*.cs test\Harness.cs test\LinkBench.cs || goto fail
"%CSC%" %OPT% /out:barstest.exe src\Core\*.cs src\Crypto\*.cs src\Links\*.cs src\Mesh\*.cs src\Control\*.cs src\Bars\*.cs test\Harness.cs test\BarsTest.cs || goto fail
"%CSC%" %OPT% /out:meshbench.exe src\Core\*.cs src\Crypto\*.cs src\Links\*.cs src\Mesh\*.cs src\Control\*.cs src\Bars\*.cs test\Harness.cs test\MeshBench.cs || goto fail
"%CSC%" %OPT% /out:gatetest.exe src\Core\*.cs src\Crypto\*.cs src\Links\*.cs src\Mesh\*.cs src\Control\*.cs src\Gate\*.cs test\Harness.cs test\GateTest.cs || goto fail
"%CSC%" %OPT% /out:listenbench.exe src\Core\*.cs src\Crypto\*.cs src\Links\*.cs src\Mesh\*.cs src\Control\*.cs src\Gate\*.cs src\Listen\*.cs test\Harness.cs test\ListenBench.cs || goto fail
"%CSC%" %OPT% /out:ipbench.exe src\Core\*.cs src\Crypto\*.cs src\Links\*.cs src\Mesh\*.cs src\Control\*.cs src\Gate\*.cs src\Ip\*.cs src\Bars\*.cs test\FakeTun.cs test\Harness.cs test\IpNode.cs test\IpBench.cs || goto fail
"%CSC%" %OPT% /out:natbench.exe src\Core\*.cs src\Crypto\*.cs src\Links\*.cs src\Mesh\*.cs src\Control\*.cs src\Gate\*.cs src\Ip\*.cs src\Bars\*.cs test\FakeTun.cs test\Harness.cs test\IpNode.cs test\NatBench.cs || goto fail
"%CSC%" %OPT% /out:pingbench.exe src\Core\*.cs src\Crypto\*.cs src\Links\*.cs src\Mesh\*.cs src\Control\*.cs src\Gate\*.cs src\Ip\*.cs src\Ping\*.cs src\Bars\*.cs test\FakeTun.cs test\Harness.cs test\IpNode.cs test\PingBench.cs || goto fail
"%CSC%" %OPT% /r:System.Management.dll /out:helptest.exe src\Core\*.cs src\Crypto\*.cs src\Links\*.cs src\Mesh\*.cs src\Control\*.cs src\Gate\*.cs src\Listen\*.cs src\Ip\*.cs src\Bars\*.cs src\Ping\*.cs src\Tun\*.cs src\Sound\*.cs test\Harness.cs test\HelpTest.cs || goto fail

coretest.exe || goto fail
edittest.exe || goto fail
painttest.exe || goto fail
soundtest.exe || goto fail
cryptotest.exe || goto fail
linkbench.exe || goto fail
barstest.exe || goto fail
meshbench.exe || goto fail
gatetest.exe || goto fail
listenbench.exe || goto fail
ipbench.exe || goto fail
natbench.exe || goto fail
pingbench.exe || goto fail
helptest.exe || goto fail
echo.
echo Все проверки прошли.
exit /b 0

:fail
echo.
echo Что-то не прошло — см. выше.
pause
exit /b 1
