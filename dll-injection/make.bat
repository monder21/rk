@echo off

:: Clean previous outputs
if exist MallocDebugDLL.obj del /q MallocDebugDLL.obj
if exist MallocDebugDLL.dll del /q MallocDebugDLL.dll
if exist main.exe del /q main.exe
if exist injector.exe del /q injector.exe

:: DLL
cl /MD /DCOMPILING_DLL=1 /c MallocDebugDLL.c
if errorlevel 1 goto :eof
link /DLL MallocDebugDLL.obj user32.lib psapi.lib /OUT:MallocDebugDLL.dll
if errorlevel 1 goto :eof

:: Injector
cl injector.c /link /OUT:injector.exe
if errorlevel 1 goto :eof

:: Test program
cl /MD main.c /OUT:main.exe
if errorlevel 1 goto :eof

echo Build OK