@echo off
call "%PANSHFS_VSDEVCMD%" -arch=amd64 -host_arch=amd64 >NUL
if errorlevel 1 exit /b 1
rc.exe /nologo /fo explorer.res "%PANSHFS_SHELL_SRC%\explorer.rc"
if errorlevel 1 exit /b 1
cl.exe /nologo /std:c++17 /utf-8 /W4 /WX /O2 /MT /EHsc /LD "%PANSHFS_SHELL_SRC%\explorer.cpp" explorer.res /link /def:"%PANSHFS_SHELL_SRC%\explorer.def" /out:"%PANSHFS_SHELL_OUTPUT%\PanshExplorer.dll" ole32.lib shell32.lib shlwapi.lib comctl32.lib user32.lib
if errorlevel 1 exit /b 1
cl.exe /nologo /std:c++17 /W4 /WX /O2 /MT "%PANSHFS_SHELL_SRC%\host.cpp" /link /subsystem:windows /out:"%PANSHFS_SHELL_OUTPUT%\PanshExplorerHost.exe"
exit /b %ERRORLEVEL%
