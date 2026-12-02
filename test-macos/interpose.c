/*
 * Test helper, not part of the change: interposes clonefile() and fclonefileat() via DYLD_INSERT_LIBRARIES.
 * Calls the real function, logs inode and owner of the clone to $CLONE_LOG and, if $ATTACK is set,
 * simulates an attacker who wins the race right after the clone is created:
 *   symlink:<target>   replace the clone with a symlink to <target>
 *   hardlink:<target>  replace the clone with a hard link to <target>
 * With $SWAP_BEFORE_OPEN=symlink:<target>|hardlink:<target>, it replaces "<archive>.XXXXXX.part" right before
 * the process opens it for writing, i.e. after any check the process made on the name before opening it.
 * With $PLANT=<path>, it puts a dangling symlink to <path> under the temporary name before cloning.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/clonefile.h>
#include <sys/stat.h>
#include <unistd.h>

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { \
        const void *replacement; \
        const void *replacee; \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = {(const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee};

static void log_clone(const char *what, const char *dst) {
    const char *log = getenv("CLONE_LOG");
    FILE *f;
    struct stat st;

    if (log == NULL || (f = fopen(log, "a")) == NULL) {
        return;
    }
    if (lstat(dst, &st) == 0) {
        fprintf(f, "%s %s inode=%llu uid=%u\n", what, dst, (unsigned long long)st.st_ino, (unsigned)st.st_uid);
    }
    else {
        fprintf(f, "%s %s (missing)\n", what, dst);
    }
    fclose(f);
}

static void attack(const char *dst) {
    const char *attack = getenv("ATTACK");
    const char *again = getenv("SWAP_AGAIN");

    /* $SWAP_AGAIN: after the clone is created (and before zip_close() commits), point the archive's
       name at this file. The temporary file is named "<archive>.XXXXXX.part". */
    if (again != NULL && *again != '\0' && strlen(dst) > 12) {
        char archive[4096];
        size_t len = strlen(dst) - 12;

        if (len < sizeof(archive)) {
            memcpy(archive, dst, len);
            archive[len] = '\0';
            unlink(archive);
            if (symlink(again, archive) < 0) {
                perror("symlink (SWAP_AGAIN)");
            }
            log_clone("swap-again", archive);
        }
    }
    if (attack == NULL || *attack == '\0') {
        return;
    }
    if (strncmp(attack, "symlink:", 8) == 0) {
        unlink(dst);
        if (symlink(attack + 8, dst) < 0) {
            perror("symlink");
        }
    }
    else if (strncmp(attack, "hardlink:", 9) == 0) {
        unlink(dst);
        if (link(attack + 9, dst) < 0) {
            perror("link");
        }
    }
    log_clone(attack, dst);
}

static void plant(const char *dst) {
    const char *target = getenv("PLANT");

    if (target != NULL && *target != '\0') {
        if (symlink(target, dst) < 0) {
            perror("symlink (PLANT)");
        }
        log_clone("planted", dst);
    }
}

static int my_clonefile(const char *src, const char *dst, uint32_t flags) {
    int ret, saved;

    plant(dst);
    ret = clonefile(src, dst, flags);
    saved = errno;
    if (ret == 0) {
        log_clone("clonefile", dst);
        attack(dst);
    }
    errno = saved;
    return ret;
}

static int my_fclonefileat(int srcfd, int dst_dirfd, const char *dst, uint32_t flags) {
    int ret, saved;

    plant(dst);
    ret = fclonefileat(srcfd, dst_dirfd, dst, flags);
    saved = errno;
    if (ret == 0) {
        log_clone("fclonefileat", dst);
        attack(dst);
    }
    errno = saved;
    return ret;
}

static int my_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    size_t len = strlen(path);
    const char *swap = getenv("SWAP_BEFORE_OPEN");

    if (flags & O_CREAT) {
        va_list ap;

        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    /* only the open of the existing temporary file for writing, not the copy path's O_CREAT */
    if (swap != NULL && *swap != '\0' && !(flags & O_CREAT) && (flags & O_ACCMODE) == O_RDWR && len > 5 && strcmp(path + len - 5, ".part") == 0) {
        unlink(path);
        if (strncmp(swap, "symlink:", 8) == 0) {
            if (symlink(swap + 8, path) < 0) {
                perror("symlink (SWAP_BEFORE_OPEN)");
            }
        }
        else if (strncmp(swap, "hardlink:", 9) == 0) {
            if (link(swap + 9, path) < 0) {
                perror("link (SWAP_BEFORE_OPEN)");
            }
        }
        log_clone("swapped-before-open", path);
    }
    return open(path, flags, mode);
}

DYLD_INTERPOSE(my_clonefile, clonefile)
DYLD_INTERPOSE(my_fclonefileat, fclonefileat)
DYLD_INTERPOSE(my_open, open)
