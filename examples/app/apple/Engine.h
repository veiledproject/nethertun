// What the engine, `engine.rs`, gives the extension. Name this file as the
// extension's Objective-C bridging header.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/// Makes the tunnel of `provider`, an `NEPacketTunnelProvider`, and returns its
/// session. Where that fails, it returns 0, and the reason is in `error`, of
/// `size` bytes, at least one. Waits for the provider: never call it on a queue
/// of the system's.
int64_t engine_start(void *provider, char *error, size_t size);

/// Carries the packets of `session` until its end. Returns false where it
/// failed.
bool engine_run(int64_t session);

/// Takes the tunnel of `session` down, which ends its `engine_run`. Waits as
/// `engine_start` does.
void engine_stop(int64_t session);
