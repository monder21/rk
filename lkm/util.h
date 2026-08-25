#ifndef _RK_UTIL_H
#define _RK_UTIL_H

#include "hook.h"

// Miscellaneous stuff that either don't exist in the kernel or isn't exported

struct linux_dirent {
    unsigned long d_ino;
    unsigned long d_off;
    unsigned short d_reclen;
    char d_name[];
};

int (*rku_filename_lookup)(int dfd, struct filename* name, unsigned flags, struct path* path,
                           struct path* root) = NULL;

// Basically user_path_at, but for kernel.
static int rku_kern_path_at(unsigned int dfd, const char* name, struct path* path)
{
    if (!rku_filename_lookup)
        return 1;
    struct filename* filename = getname_kernel(name);
    int ret = rku_filename_lookup(dfd, filename, 0, path, NULL);
    putname(filename);
    return ret;
}

static int rku_init(void)
{
    rku_filename_lookup = rkh_lookup("filename_lookup");
    return 0;
}

#endif // _RK_UTIL_H
