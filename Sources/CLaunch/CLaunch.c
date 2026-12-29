#include "CLaunch.h"
#include <errno.h>
#include <stdlib.h>

#ifdef __APPLE__
#include <launch.h>

int netguard_activate_socket(const char *name, int *out, int capacity) {
    int *fds = NULL;
    size_t count = 0;
    int error = launch_activate_socket(name, &fds, &count);
    if (error != 0) return -error;
    int copied = 0;
    for (size_t i = 0; i < count && copied < capacity; i++) out[copied++] = fds[i];
    free(fds);
    return copied;
}
#else
int netguard_activate_socket(const char *name, int *out, int capacity) {
    (void)name; (void)out; (void)capacity;
    return -ENOSYS;
}
#endif
