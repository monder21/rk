#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>


int main(int argc, char* argv[])
{
    if (argc != 3) {
        printf("Usage: injector.exe <full-path-to-dll> <pid>\n");
        return 1;
    }
    const char* dllPath = argv[1];
    DWORD pid = (DWORD)atoi(argv[2]);

    HANDLE hProcess = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, pid);
    if (!hProcess) {
        printf("OpenProcess failed: %u\n", GetLastError());
        return 1;
    }

    SIZE_T pathLen = strlen(dllPath) + 1;
    LPVOID remoteMem = VirtualAllocEx(hProcess, NULL, pathLen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteMem) {
        printf("VirtualAllocEx failed: %u\n", GetLastError());
        CloseHandle(hProcess);
        return 1;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProcess, remoteMem, dllPath, pathLen, &written) || written != pathLen) {
        printf("WriteProcessMemory failed: %u\n", GetLastError());
        VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return 1;
    }

    // Get address of LoadLibraryA in process (kernel32 is always mapped at same base in every process on Windows)
    HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
    if (!hKernel32) {
        printf("GetModuleHandleA(kernel32) failed\n");
        VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return 1;
    }

    FARPROC pLoadLibraryA = GetProcAddress(hKernel32, "LoadLibraryA");
    if (!pLoadLibraryA) {
        printf("GetProcAddress(LoadLibraryA) failed\n");
        VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return 1;
    }

    HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)pLoadLibraryA, remoteMem, 0, NULL);
    if (!hThread) {
        printf("CreateRemoteThread failed: %u\n", GetLastError());
        VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return 1;
    }

    WaitForSingleObject(hThread, INFINITE);

    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);
    if (exitCode == 0) {
        printf("Remote LoadLibraryA returned NULL (failed to load DLL)\n");
    } else {
        printf("DLL loaded at remote address 0x%p\n", (void*)exitCode);
    }

    CloseHandle(hThread);
    VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
    CloseHandle(hProcess);

    return 0;
}
