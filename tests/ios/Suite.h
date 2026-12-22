// What the suite's library, `src/lib.rs`, gives the app and the extension.

#include <stdbool.h>

/// Runs every scenario, or with `network` the checks that need the user, with the tunnel of `provider`, an
/// `NEPacketTunnelProvider`, as the run `run`, and returns at its end.
/// `folder` is the path of the app group's folder.
void suite_run(void *provider, const char *run, const char *folder, bool network);

/// Is the engine of the handover `name` in this process, and returns whether
/// it carried the tunnel to its end.
bool suite_engine(const char *folder, const char *name);

