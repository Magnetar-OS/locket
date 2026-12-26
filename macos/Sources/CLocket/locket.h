// The engine of the app. `crates/locket-mac/src/ffi.rs` is the other half and
// says what each call does; keep the two together.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct LocketHandle LocketHandle;

// Called from the engine's own threads. Returns the choice that was allowed,
// or a negative number for no.
typedef int32_t (*LocketAsk)(void *_Nullable context, const char *_Nonnull question);

LocketHandle *_Nullable locket_start(const char *_Nonnull vault_path, LocketAsk _Nonnull ask,
                                     void *_Nullable context,
                                     char *_Nullable *_Nonnull error);
bool locket_is_unlocked(const LocketHandle *_Nonnull handle);
char *_Nullable locket_unlock(const LocketHandle *_Nonnull handle,
                              const uint8_t *_Nullable passphrase, size_t length);
char *_Nullable locket_create(const LocketHandle *_Nonnull handle,
                              const uint8_t *_Nullable passphrase, size_t length);
void locket_lock(const LocketHandle *_Nonnull handle);
char *_Nullable locket_tick(const LocketHandle *_Nonnull handle);
char *_Nullable locket_set_up_browsers(const char *_Nonnull host, const char *_Nonnull extension,
                                       const char *_Nonnull other_id,
                                       char *_Nullable *_Nonnull error);
char *_Nullable locket_sync_server(const LocketHandle *_Nonnull handle);
char *_Nullable locket_sync_begin(const LocketHandle *_Nonnull handle, const char *_Nonnull server,
                                  char *_Nullable *_Nonnull error);
char *_Nullable locket_sync_finish(const LocketHandle *_Nonnull handle);
void locket_sync_cancel(const LocketHandle *_Nonnull handle);
char *_Nullable locket_sync_run(const LocketHandle *_Nonnull handle);
char *_Nullable locket_sync_sign_out(const LocketHandle *_Nonnull handle);
void locket_string_free(char *_Nullable string);
