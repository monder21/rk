#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <imagehlp.h>   // for IMAGE_* types (or use <winnt.h> in newer SDKs)
#include <psapi.h>
#pragma comment(lib, "psapi.lib")  // MSVC; omit for MinGW and use -lpsapi
#include <string.h>
#include <ctype.h>

#include "MallocDebugDLL.h"


// Logger

// Typedefs for original functions
typedef void* (__cdecl* malloc_t)(size_t);
typedef void* (__cdecl* calloc_t)(size_t, size_t);
typedef void* (__cdecl* realloc_t)(void*, size_t);
typedef void(__cdecl* free_t)(void*);

// Original function pointers (saved during Init)
static malloc_t  g_pfnMallocOrig = NULL;
static calloc_t  g_pfnCallocOrig = NULL;
static realloc_t g_pfnReallocOrig = NULL;
static free_t    g_pfnFreeOrig = NULL;

// Reference count for Init/Done
static LONG g_HookRefCount = 0;

// Simple allocation log
typedef struct ALLOC_RECORD {
    void* ptr;
    size_t size;
    const char* op;  // "malloc", "calloc", "realloc"
} ALLOC_RECORD;

#define MAX_RECORDS 2048

static ALLOC_RECORD g_AllocLog[MAX_RECORDS];

// Small helper (no malloc, no fancy lib calls)
static void DebugPrint(const char* msg)
{
    // Use WriteFile to avoid CRT allocation side effects
    DWORD written;
    HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
    if (h != INVALID_HANDLE_VALUE && h != NULL) {
        WriteFile(h, msg, (DWORD)lstrlenA(msg), &written, NULL);
    }
}

// Integer to hex string (no CRT allocation)
static void PtrToHexString(void* p, char* buf, size_t bufSize)
{
    static const char hex[] = "0123456789ABCDEF";
    uintptr_t v = (uintptr_t)p;
    char tmp[2 + sizeof(uintptr_t) * 2 + 1];
    size_t i, n = sizeof(uintptr_t) * 2;

    tmp[0] = '0';
    tmp[1] = 'x';
    for (i = 0; i < n; ++i) {
        unsigned shift = (unsigned)((n - 1 - i) * 4);
        tmp[2 + i] = hex[(v >> shift) & 0xF];
    }
    tmp[2 + n] = '\0';

    lstrcpynA(buf, tmp, (int)bufSize);
}

static int FindRecordIndex(void* ptr)
{
    for (int i = 0; i < MAX_RECORDS; ++i) {
        if (g_AllocLog[i].ptr == ptr) {
            return i;
        }
    }
    return -1;
}

static void AddRecord(void* ptr, size_t size, const char* op)
{
    if (!ptr) return;

    // Reuse slot if same pointer already tracked (paranoid)
    int idx = FindRecordIndex(ptr);
    if (idx >= 0) {
        g_AllocLog[idx].size = size;
        g_AllocLog[idx].op = op;
        return;
    }

    for (int i = 0; i < MAX_RECORDS; ++i) {
        if (g_AllocLog[i].ptr == NULL) {
            g_AllocLog[i].ptr = ptr;
            g_AllocLog[i].size = size;
            g_AllocLog[i].op = op;
            return;
        }
    }

    DebugPrint("MallocDebug: allocation log full, cannot track more blocks.\r\n");
}

static void RemoveRecord(void* ptr, const char* op)
{
    if (!ptr) return;

    int idx = FindRecordIndex(ptr);
    if (idx < 0) {
        char msg[128];
        char buf[64];
        PtrToHexString(ptr, buf, sizeof(buf));
        wsprintfA(msg, "MallocDebug: %s on unknown pointer %s\r\n", op, buf);
        DebugPrint(msg);
        return;
    }

    g_AllocLog[idx].ptr = NULL;
    g_AllocLog[idx].size = 0;
    g_AllocLog[idx].op = NULL;
}


// Helpers

static int strcase_equal(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        ++a; ++b;
    }
    return *a == *b;
}

static const char* GetBaseName(const char* path)
{
    if (!path) return path;
    const char* p1 = strrchr(path, '\\');
    const char* p2 = strrchr(path, '/');
    const char* b = p1 > p2 ? p1 : p2;
    return b ? b + 1 : path;
}

// IAT patching

static BOOL PatchIAT_Module(HMODULE hModule, BOOL install, const char* targetDllName)
{
    if (!hModule) return FALSE;
    if (!targetDllName) return FALSE;

    BYTE* base = (BYTE*)hModule;
    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)base;
    if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;

    PIMAGE_NT_HEADERS pNt = (PIMAGE_NT_HEADERS)(base + pDos->e_lfanew);
    if (pNt->Signature != IMAGE_NT_SIGNATURE) return FALSE;

    IMAGE_DATA_DIRECTORY impDir = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (impDir.VirtualAddress == 0 || impDir.Size == 0) return FALSE;

    PIMAGE_IMPORT_DESCRIPTOR pDesc = (PIMAGE_IMPORT_DESCRIPTOR)(base + impDir.VirtualAddress);

    for (; pDesc->Name != 0; ++pDesc) {
        const char* rawDllName = (const char*)(base + pDesc->Name);
        const char* dllName = GetBaseName(rawDllName);

        // Only process descriptors that match the requested DLL name (case-insensitive)
        if (!strcase_equal(dllName, targetDllName)) continue;

        // If there is no ILT (OriginalFirstThunk == 0) we cannot reliably get names
        if (pDesc->OriginalFirstThunk == 0) {
            DebugPrint("MallocDebug: skipping descriptor with no OriginalFirstThunk (no names available)\r\n");
            continue; // Skip rather than misinterpreting pointers as IMAGE_IMPORT_BY_NAME
        }

        PIMAGE_THUNK_DATA pOriginalFirstThunk = (PIMAGE_THUNK_DATA)(base + pDesc->OriginalFirstThunk);
        PIMAGE_THUNK_DATA pFirstThunk = (PIMAGE_THUNK_DATA)(base + pDesc->FirstThunk);
        if (!pOriginalFirstThunk || !pFirstThunk) continue;

        for (; pOriginalFirstThunk->u1.AddressOfData != 0; ++pOriginalFirstThunk, ++pFirstThunk) {

            if (IMAGE_SNAP_BY_ORDINAL(pOriginalFirstThunk->u1.Ordinal)) continue;
            
            PIMAGE_IMPORT_BY_NAME pImport = (PIMAGE_IMPORT_BY_NAME)(base + pOriginalFirstThunk->u1.AddressOfData);
            const char* funcName = (const char*)pImport->Name;
            if (!funcName) continue;

            void* newTarget = NULL;
            void* origTarget = (void*)(uintptr_t)pFirstThunk->u1.Function;

            if (install) {
                if (lstrcmpiA(funcName, "malloc") == 0) {
                    if (!g_pfnMallocOrig) g_pfnMallocOrig = (malloc_t)origTarget;
                    newTarget = MallocDebug_malloc;
                } else if (lstrcmpiA(funcName, "calloc") == 0) {
                    if (!g_pfnCallocOrig) g_pfnCallocOrig = (calloc_t)origTarget;
                    newTarget = MallocDebug_calloc;
                } else if (lstrcmpiA(funcName, "realloc") == 0) {
                    if (!g_pfnReallocOrig) g_pfnReallocOrig = (realloc_t)origTarget;
                    newTarget = MallocDebug_realloc;
                } else if (lstrcmpiA(funcName, "free") == 0) {
                    if (!g_pfnFreeOrig) g_pfnFreeOrig = (free_t)origTarget;
                    newTarget = MallocDebug_free;
                }
            } else {
                // Uninstall only when slot points at our wrappers
                if ((void*)(uintptr_t)pFirstThunk->u1.Function == (void*)MallocDebug_malloc) {
                    newTarget = (void*)g_pfnMallocOrig;
                } else if ((void*)(uintptr_t)pFirstThunk->u1.Function == (void*)MallocDebug_calloc) {
                    newTarget = (void*)g_pfnCallocOrig;
                } else if ((void*)(uintptr_t)pFirstThunk->u1.Function == (void*)MallocDebug_realloc) {
                    newTarget = (void*)g_pfnReallocOrig;
                } else if ((void*)(uintptr_t)pFirstThunk->u1.Function == (void*)MallocDebug_free) {
                    newTarget = (void*)g_pfnFreeOrig;
                }
            }

            if (newTarget != NULL) {
                DWORD oldProtect;
                if (!VirtualProtect(&pFirstThunk->u1.Function, sizeof(void*), PAGE_READWRITE, &oldProtect)) {
                    DebugPrint("MallocDebug: VirtualProtect failed.\r\n");
                    return FALSE;
                }

#ifdef _WIN64
                pFirstThunk->u1.Function = (ULONGLONG)(uintptr_t)newTarget;
#else
                pFirstThunk->u1.Function = (DWORD)(uintptr_t)newTarget;
#endif
                VirtualProtect(&pFirstThunk->u1.Function, sizeof(void*), oldProtect, &oldProtect);

                DebugPrint("Patched import: ");
                DebugPrint(funcName);
                DebugPrint(" from ");
                DebugPrint(dllName);
                DebugPrint("\r\n");
            }
        }
    }
    return TRUE;
}

static void PatchIAT(BOOL install, const char* targetDllName)
{
    if (!targetDllName) return;
    HMODULE mods[1024];
    DWORD cbNeeded = 0;
    if (!EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &cbNeeded)) {
        DebugPrint("MallocDebug: EnumProcessModules failed.\r\n");
        return;
    }
    int count = (int)(cbNeeded / sizeof(HMODULE));
    for (int i = 0; i < count; ++i) {
        // Patch only descriptors that match targetDllName
        PatchIAT_Module(mods[i], install, targetDllName);
    }
}


// Public API: Init / Done

void MallocDebug_Init(void)
{
    // reference-counted, multiple Init calls allowed
    LONG prev = InterlockedIncrement(&g_HookRefCount);
    if (prev > 1) {
        return;  // already installed
    }

    // Clear log
    for (int i = 0; i < MAX_RECORDS; ++i) {
        g_AllocLog[i].ptr = NULL;
        g_AllocLog[i].size = 0;
        g_AllocLog[i].op = NULL;
    }

   PatchIAT(TRUE, "api-ms-win-crt-heap-l1-1-0.dll");
}

void MallocDebug_Done(void)
{
    LONG prev = InterlockedDecrement(&g_HookRefCount);
    if (prev > 1) {
        return;  // someone else still holds the hook
    }

    PatchIAT(FALSE, "api-ms-win-crt-heap-l1-1-0.dll");

    // Report leaks
    DebugPrint("MallocDebug: checking for leaks...\r\n");
    int leaks = 0;
    for (int i = 0; i < MAX_RECORDS; ++i) {
        if (g_AllocLog[i].ptr != NULL) {
            char msg[160];
            char bufPtr[64];
            PtrToHexString(g_AllocLog[i].ptr, bufPtr, sizeof(bufPtr));
            wsprintfA(msg,
                "  Leak: ptr=%s size=%zu last_op=%s\r\n",
                bufPtr,
                (size_t)g_AllocLog[i].size,
                g_AllocLog[i].op ? g_AllocLog[i].op : "?");
            DebugPrint(msg);
            leaks++;
        }
    }
    if (leaks == 0) {
        DebugPrint("MallocDebug: no leaks detected.\r\n");
    }
}


// Substitution functions

void* __cdecl MallocDebug_malloc(size_t size)
{
    void* p = NULL;

    if (!g_pfnMallocOrig) {
        DebugPrint("MallocDebug: malloc called but original pointer is NULL.\r\n");
        return NULL;
    }

    p = g_pfnMallocOrig(size);
    AddRecord(p, size, "malloc");
    return p;
}

void* __cdecl MallocDebug_calloc(size_t num, size_t size)
{
    void* p = NULL;

    if (!g_pfnCallocOrig) {
        DebugPrint("MallocDebug: calloc called but original pointer is NULL.\r\n");
        return NULL;
    }

    p = g_pfnCallocOrig(num, size);
    AddRecord(p, num * size, "calloc");
    return p;
}

void* __cdecl MallocDebug_realloc(void* ptr, size_t size)
{
    if (!g_pfnReallocOrig) {
        DebugPrint("MallocDebug: realloc called but original pointer is NULL.\r\n");
        return NULL;
    }

    // Handle special cases according to C semantics
    if (ptr == NULL) {
        // behaves like malloc
        void* p = g_pfnReallocOrig(NULL, size);
        AddRecord(p, size, "realloc(NULL, size)");
        return p;
    }

    if (size == 0) {
        // behaves like free(ptr) and returns NULL (on MSVC)
        RemoveRecord(ptr, "realloc(ptr, 0)");
        void* p = g_pfnReallocOrig(ptr, 0);
        // On MSVC it should be NULL, but if not, treat as new allocation.
        if (p) {
            AddRecord(p, 0, "realloc(ptr,0)");
        }
        return p;
    }

    // Normal realloc case
    // First call original realloc
    void* newPtr = g_pfnReallocOrig(ptr, size);

    if (!newPtr) {
        // realloc failed: old block still valid; leave record as is
        return NULL;
    }

    // realloc succeeded: old pointer invalid, newPtr valid
    RemoveRecord(ptr, "realloc(old)");
    AddRecord(newPtr, size, "realloc");
    return newPtr;
}

void __cdecl MallocDebug_free(void* ptr)
{
    if (!g_pfnFreeOrig) {
        DebugPrint("MallocDebug: free called but original pointer is NULL.\r\n");
        return;
    }

    if (!ptr) {
        // free(NULL) is allowed and does nothing
        return;
    }

    RemoveRecord(ptr, "free");
    g_pfnFreeOrig(ptr);
}


// Entry Point

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    switch (fdwReason)
    {
    case DLL_PROCESS_ATTACH:
        DebugPrint("MallocDebug: DLL_PROCESS_ATTACH\n");
        MallocDebug_Init();
        break;

    case DLL_PROCESS_DETACH:
        // Unsafe?
        DebugPrint("MallocDebug: DLL_PROCESS_DETACH\n");
        MallocDebug_Done();
        break;

        // We don't use DLL_THREAD_ATTACH and DLL_THREAD_DETACH here
    }
    return TRUE;
}
