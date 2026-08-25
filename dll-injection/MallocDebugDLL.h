#pragma once

#include <stddef.h>

#if COMPILING_DLL
    #define DLL __declspec(dllexport)
#elif IMPORTING_FROM_DLL
    #define DLL __declspec(dllimport)
#else
    #define DLL
#endif

void DLL MallocDebug_Init(void);
void DLL MallocDebug_Done(void);

void* __cdecl MallocDebug_malloc(size_t size);
void* __cdecl MallocDebug_calloc(size_t num, size_t size);
void* __cdecl MallocDebug_realloc(void* ptr, size_t size);
void  __cdecl MallocDebug_free(void* ptr);
