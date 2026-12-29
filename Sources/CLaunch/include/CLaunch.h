#ifndef CLAUNCH_H
#define CLAUNCH_H

/// Copies the sockets that launchd opened for this service into `out`.
/// Returns the number of sockets, or a negative errno value.
/// See launch_activate_socket(3). launchd binds port 53, so the service itself never needs root.
int netguard_activate_socket(const char *name, int *out, int capacity);

#endif
