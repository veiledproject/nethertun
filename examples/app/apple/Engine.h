// What the engine, `engine.rs`, gives the extension. Name this file as the
// extension's Objective-C bridging header.

#include <stdbool.h>
#include <stddef.h>

/// Makes the tunnel of `provider`, an `NEPacketTunnelProvider`, and returns
/// whether it is up. Where it is not, the reason is in `error`, of `size` bytes.
/// Waits for the provider: call it on a thread of your own.
bool engine_start(void *provider, char *error, size_t size);

/// Carries the tunnel's packets until its end. Returns false where it failed.
bool engine_run(void);

/// Takes the tunnel down, which ends `engine_run`. Waits as `engine_start`.
void engine_stop(void);
