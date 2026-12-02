/*
 * Test helper, not part of the change: adds an entry to an existing archive using the public API.
 * Since the existing entries are unchanged, zip_close() uses the cloning code path
 * (ZIP_SOURCE_BEGIN_WRITE_CLONING) and falls back to copying if that fails.
 *
 * If $SWAP_ARCHIVE is set, the archive is replaced by a symlink to that file between
 * zip_open() and zip_close(), as someone who can write to its directory could do.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zip.h>

int main(int argc, char *argv[]) {
    zip_t *za;
    zip_source_t *zs;
    int err;
    const char *swap, *after;
    static const char data[] = "new content\n";

    if (argc != 2) {
        fprintf(stderr, "usage: %s archive.zip\n", argv[0]);
        return 2;
    }
    if ((za = zip_open(argv[1], 0, &err)) == NULL) {
        zip_error_t error;
        zip_error_init_with_code(&error, err);
        fprintf(stderr, "zip_open: %s\n", zip_error_strerror(&error));
        return 1;
    }
    if ((zs = zip_source_buffer(za, data, strlen(data), 0)) == NULL || zip_file_add(za, "new.txt", zs, ZIP_FL_OVERWRITE) < 0) {
        fprintf(stderr, "zip_file_add: %s\n", zip_strerror(za));
        zip_source_free(zs);
        zip_discard(za);
        return 1;
    }
    if ((swap = getenv("SWAP_ARCHIVE")) != NULL && *swap != '\0') {
        if (unlink(argv[1]) < 0 || symlink(swap, argv[1]) < 0) {
            perror("SWAP_ARCHIVE");
            return 1;
        }
    }
    /* $AFTER_OPEN=unlink|rename: remove or move the archive after zip_open() (legitimate, no attack). */
    if ((after = getenv("AFTER_OPEN")) != NULL && *after != '\0') {
        if ((strcmp(after, "unlink") == 0 && unlink(argv[1]) < 0) || (strcmp(after, "rename") == 0 && rename(argv[1], "moved.zip") < 0)) {
            perror("AFTER_OPEN");
            return 1;
        }
    }
    if (zip_close(za) < 0) {
        fprintf(stderr, "zip_close: %s\n", zip_strerror(za));
        zip_discard(za);
        return 1;
    }
    printf("zip_close OK\n");
    return 0;
}
