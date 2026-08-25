#include <stdio.h>
#include <stdlib.h>   // malloc, calloc, realloc, free
#include <windows.h>  // GetCurrentProcessId

int main(void)
{   

    // Wait for DLL injection
    printf("PID: %lu\n", (unsigned long)GetCurrentProcessId());
    printf("Press to continue...\n");
    fflush(stdout);
    getchar();  

    // Properly freed block (no leak)
    char* buf1 = (char*)malloc(100);
    if (buf1) {
        snprintf(buf1, 100, "okay okay");
        free(buf1);
    }

    // Intentionally leaked block
    char* buf2 = (char*)malloc(50);
    if (buf2) {
        snprintf(buf2, 50, "this will be leaked");
        // no free(buf2);
    }

    // calloc + realloc + free (no leak)
    int* arr = (int*)calloc(10, sizeof(int));
    if (arr) {
        for (int i = 0; i < 10; ++i) arr[i] = i * i;
        arr = (int*)realloc(arr, 20 * sizeof(int));
        if (arr)
            for (int i = 10; i < 20; ++i) arr[i] = i * i;
        free(arr);
    }

    // realloc(NULL, size) behaviour (acts like malloc)
    char* buf3 = (char*)realloc(NULL, 200);
    if (buf3) {
        snprintf(buf3, 200, "realloc(NULL, size) test");
        free(buf3);
    }

    // realloc(ptr, 0) behaviour (acts like free)
    char* buf4 = (char*)malloc(30);
    if (buf4) {
        snprintf(buf4, 30, "realloc(ptr,0) test");
        buf4 = (char*)realloc(buf4, 0);  // should free buf4
        // buf4 should now be NULL on MSVC, but we don't rely on it.
    }
    return 0;
}
