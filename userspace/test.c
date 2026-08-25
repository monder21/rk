#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void test_ls_like(const char* path)
{
    printf("\n[ls] %s\n", path);
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "ls -la '%s' 2>/dev/null", path);
    system(cmd);
}

static void test_scandir(const char* path)
{
    printf("\n[scandir] %s\n", path);
    struct dirent** ents = NULL;
    int n = scandir(path, &ents, NULL, alphasort);
    if (n < 0) {
        perror("scandir");
        return;
    }
    for (int i = 0; i < n; i++) {
        printf("%s\n", ents[i]->d_name);
        free(ents[i]);
    }
    free(ents);
}

static void test_scandirat(const char* path)
{
    printf("\n[scandirat] %s\n", path);
    struct dirent** ents = NULL;
    char* cwd = getcwd(NULL, 0);
    int dfd = open(cwd, O_PATH | O_DIRECTORY);
    int n = scandirat(dfd, path, &ents, NULL, alphasort);
    if (n < 0) {
        perror("scandirat");
        return;
    }
    for (int i = 0; i < n; i++) {
        printf("%s\n", ents[i]->d_name);
        free(ents[i]);
    }
    free(ents);
}

static void test_readdir(const char* path)
{
    printf("\n[readdir] %s\n", path);
    DIR* d = opendir(path);
    if (!d)
        return;
    struct dirent* de;
    while ((de = readdir(d)) != NULL)
        printf("%s\n", de->d_name);
    closedir(d);
}

static void test_readdir64(const char* path)
{
    printf("\n[readdir64] %s\n", path);
    DIR* d = opendir(path);
    if (!d)
        return;
    struct dirent64* de;
    while ((de = readdir64(d)) != NULL)
        printf("%s\n", de->d_name);
    closedir(d);
}

static void test_readdir_r(const char* path)
{
    printf("\n[readdir_r] %s\n", path);
    DIR* d = opendir(path);
    if (!d)
        return;
    struct dirent ent, *res = NULL;
    while (readdir_r(d, &ent, &res) == 0 && res)
        printf("%s\n", res->d_name);
    closedir(d);
}

static void test_readdir64_r(const char* path)
{
    printf("\n[readdir64_r] %s\n", path);
    DIR* d = opendir(path);
    if (!d)
        return;
    struct dirent64 ent, *res = NULL;
    while (readdir64_r(d, &ent, &res) == 0 && res)
        printf("%s\n", res->d_name);
    closedir(d);
}

int main(int argc, char** argv)
{
    const char* path = argc > 1 ? argv[1] : ".";
    test_ls_like(path);
    test_scandir(path);
    test_scandirat(path);
    test_readdir(path);
    test_readdir64(path);
    test_readdir_r(path);
    test_readdir64_r(path);
    return 0;
}
