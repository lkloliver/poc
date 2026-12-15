/*
 * Directed allocator-live reproducer for partial participant key-material
 * deserialization.  The production setter returns without deinitializing the
 * salt and sender-key sequences allocated before the final sequence fails.
 */
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../../src/security/builtin_plugins/tests/common/src/loader.c"
#include "ddsi__gc.h"
#include "../../../src/security/builtin_plugins/tests/set_remote_participant_crypto_tokens/src/set_remote_participant_crypto_tokens_utests.c"

typedef union tracked_header
{
  struct { size_t size; } value;
  max_align_t alignment;
} tracked_header;

static _Atomic size_t tracked_live;
static _Atomic size_t tracked_alloc_calls;
static _Atomic size_t tracked_free_calls;

static void *tracked_malloc(size_t size)
{
  tracked_header *h = malloc(sizeof(*h) + size);
  if (h == NULL)
    return NULL;
  h->value.size = size;
  atomic_fetch_add_explicit(&tracked_live, size, memory_order_relaxed);
  atomic_fetch_add_explicit(&tracked_alloc_calls, 1, memory_order_relaxed);
  return h + 1;
}

static void *tracked_calloc(size_t count, size_t size)
{
  const size_t total = count * size;
  void *p = tracked_malloc(total);
  if (p != NULL)
    memset(p, 0, total);
  return p;
}

static void *tracked_realloc(void *ptr, size_t size)
{
  if (ptr == NULL)
    return tracked_malloc(size);
  tracked_header *old_h = (tracked_header *)ptr - 1;
  const size_t old_size = old_h->value.size;
  tracked_header *new_h = realloc(old_h, sizeof(*new_h) + size);
  if (new_h == NULL)
    return NULL;
  new_h->value.size = size;
  if (size >= old_size)
    atomic_fetch_add_explicit(&tracked_live, size - old_size, memory_order_relaxed);
  else
    atomic_fetch_sub_explicit(&tracked_live, old_size - size, memory_order_relaxed);
  return new_h + 1;
}

static void tracked_free(void *ptr)
{
  if (ptr != NULL)
  {
    tracked_header *h = (tracked_header *)ptr - 1;
    atomic_fetch_sub_explicit(&tracked_live, h->value.size, memory_order_relaxed);
    atomic_fetch_add_explicit(&tracked_free_calls, 1, memory_order_relaxed);
    free(h);
  }
}

static int fixture_init_plain(void)
{
  ddsrt_set_allocator((ddsrt_allocation_ops_t){
      .malloc = tracked_malloc,
      .calloc = tracked_calloc,
      .realloc = tracked_realloc,
      .free = tracked_free});
  allocate_shared_secret();
  plugins = load_plugins(NULL, NULL, &crypto, NULL);
  if (plugins == NULL || register_local_participant() != 0 ||
      register_remote_participant() != 0 || create_crypto_tokens() != 0)
    return -1;
  plugins->gv.gcreq_queue = ddsi_gcreq_queue_new(&plugins->gv);
  return 0;
}

static void drain_gc_steps(void)
{
  while (ddsi_gcreq_queue_step(plugins->gv.gcreq_queue))
    dds_sleepfor(DDS_MSECS(1));
}

static void fixture_fini_plain(void)
{
  struct ddsi_gcreq_queue *q = plugins->gv.gcreq_queue;
  unregister_participants();
  drain_gc_steps();
  ddsi_gcreq_queue_free(q);
  plugins->gv.gcreq_queue = NULL;
  deallocate_shared_secret();
  unload_plugins(plugins);
}

static DDS_Security_boolean set_once(DDS_Security_SecurityException *exception)
{
  DDS_Security_boolean result =
      crypto->crypto_key_exchange->set_remote_participant_crypto_tokens(
          crypto->crypto_key_exchange, local_crypto_handle,
          remote_crypto_handle, &tokens, exception);
  drain_gc_steps();
  return result;
}

int main(int argc, char **argv)
{
  DDS_Security_SecurityException exception = DDS_SECURITY_EXCEPTION_INIT;
  DDS_Security_OctetSeq *value;
  const char *mode = argc > 1 ? argv[1] : "partial";
  const unsigned long iterations = argc > 2 ? strtoul(argv[2], NULL, 10) : 10000;
  uint32_t valid_length;
  size_t live_before;
  size_t live_after;
  DDS_Security_boolean result = false;

  setvbuf(stdout, NULL, _IONBF, 0);
  if (fixture_init_plain() != 0)
  {
    fprintf(stderr, "fixture initialization failed\n");
    return 2;
  }

  value = &tokens._buffer[0].binary_properties._buffer[0].value;
  valid_length = value->_length;
  if (strcmp(mode, "valid") == 0)
  {
    /* Keep the complete serialized key material. */
  }
  else if (strcmp(mode, "early") == 0)
  {
    value->_length = 1;
  }
  else if (strcmp(mode, "partial") == 0 && valid_length >= 4)
  {
    /* Remove only the final receiver-specific OctetSeq length field. */
    value->_length = valid_length - 4;
  }
  else
  {
    fprintf(stderr, "usage: %s {valid|early|partial} [iterations]\n", argv[0]);
    return 64;
  }

  result = set_once(&exception);
  printf("warmup mode=%s valid_length=%u supplied_length=%u result=%d exception=%d\n",
      mode, valid_length, value->_length, (int) result, exception.code);
  reset_exception(&exception);
  if ((strcmp(mode, "valid") == 0) != (result != false))
    return 3;

  live_before = atomic_load_explicit(&tracked_live, memory_order_relaxed);
  for (unsigned long i = 0; i < iterations; i++)
  {
    result = set_once(&exception);
    if ((strcmp(mode, "valid") == 0) != (result != false))
    {
      fprintf(stderr, "unexpected result at iteration %lu: %d\n", i, (int) result);
      return 4;
    }
    reset_exception(&exception);
  }
  live_after = atomic_load_explicit(&tracked_live, memory_order_relaxed);
  printf("iterations=%lu live_before=%zu live_after=%zu live_delta=%zu "
         "alloc_calls=%zu free_calls=%zu\n",
      iterations, live_before, live_after, live_after - live_before,
      atomic_load_explicit(&tracked_alloc_calls, memory_order_relaxed),
      atomic_load_explicit(&tracked_free_calls, memory_order_relaxed));

  value->_length = valid_length;
  fixture_fini_plain();
  printf("post_fixture_live=%zu\n",
      atomic_load_explicit(&tracked_live, memory_order_relaxed));
  ddsrt_set_allocator((ddsrt_allocation_ops_t){0});
  return 0;
}
