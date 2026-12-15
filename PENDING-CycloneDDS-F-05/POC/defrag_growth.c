// Targeted Cyclone DDS 11.0.1 defragmenter retention probe.
//
// This intentionally uses the internal receive-administration API.  The
// mirrored structures below are read-only probes of private 11.0.1 state;
// production source is not modified.

#include <assert.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <mach/mach.h>
#include <malloc/malloc.h>

#include "dds/ddsrt/avl.h"
#include "dds/ddsrt/log.h"
#include "dds/ddsi/ddsi_radmin.h"
#include "ddsi__radmin.h"

struct probe_defrag_iv {
  ddsrt_avl_node_t avlnode;
  uint32_t min, maxp1;
  struct ddsi_rdata *first;
  struct ddsi_rdata *last;
};

struct probe_rsample {
  union {
    struct {
      ddsrt_avl_node_t avlnode;
      ddsrt_avl_tree_t fragtree;
      struct probe_defrag_iv *lastfrag;
      struct ddsi_rsample_info *sampleinfo;
      ddsi_seqno_t seq;
    } defrag;
  } u;
};

struct probe_defrag {
  ddsrt_avl_tree_t sampletree;
  struct probe_rsample *max_sample;
  uint32_t n_samples;
  uint32_t max_samples;
  enum ddsi_defrag_drop_mode drop_mode;
  uint64_t discarded_bytes;
  const struct ddsrt_log_cfg *logcfg;
  bool trace;
};

static int compare_u32 (const void *va, const void *vb)
{
  const uint32_t a = *(const uint32_t *) va;
  const uint32_t b = *(const uint32_t *) vb;
  return (a > b) - (a < b);
}

static const ddsrt_avl_treedef_t probe_iv_treedef =
  DDSRT_AVL_TREEDEF_INITIALIZER (
    offsetof (struct probe_defrag_iv, avlnode),
    offsetof (struct probe_defrag_iv, min),
    compare_u32, NULL);

static size_t interval_count (const struct ddsi_defrag *d)
{
  const struct probe_defrag *pd = (const struct probe_defrag *) d;
  if (pd->max_sample == NULL)
    return 0;

  size_t count = 0;
  ddsrt_avl_iter_t it;
  for (const struct probe_defrag_iv *iv =
         ddsrt_avl_iter_first (&probe_iv_treedef,
           &pd->max_sample->u.defrag.fragtree, &it);
       iv != NULL; iv = ddsrt_avl_iter_next (&it))
    count++;
  return count;
}

static uint32_t sample_count (const struct ddsi_defrag *d)
{
  return ((const struct probe_defrag *) d)->n_samples;
}

static uint64_t current_rss_bytes (void)
{
  mach_task_basic_info_data_t info;
  mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
  if (task_info (mach_task_self (), MACH_TASK_BASIC_INFO,
                 (task_info_t) &info, &count) != KERN_SUCCESS)
    return 0;
  return info.resident_size;
}

static uint64_t malloc_in_use_bytes (void)
{
  malloc_statistics_t stats;
  malloc_zone_statistics (malloc_default_zone (), &stats);
  return stats.size_in_use;
}

static void report (const char *phase, size_t inserted,
                    const struct ddsi_defrag *defrag)
{
  printf ("phase=%s inserted=%zu samples=%" PRIu32
          " intervals=%zu rss_bytes=%" PRIu64
          " malloc_in_use_bytes=%" PRIu64 "\n",
          phase, inserted, sample_count (defrag), interval_count (defrag),
          current_rss_bytes (), malloc_in_use_bytes ());
  fflush (stdout);
}

static void add_sparse_fragment (struct ddsi_rbufpool *pool,
                                 struct ddsi_defrag *defrag,
                                 ddsi_seqno_t seq, uint32_t sample_size,
                                 uint32_t offset)
{
  struct ddsi_rmsg *rmsg = ddsi_rmsg_new (pool);
  if (rmsg == NULL) {
    fprintf (stderr, "ddsi_rmsg_new failed at offset=%" PRIu32 "\n", offset);
    exit (2);
  }
  ddsi_rmsg_setsize (rmsg, 0);

  struct ddsi_rdata *rdata = ddsi_rdata_new (rmsg, offset, offset + 1, 0, 0, 0);
  if (rdata == NULL) {
    fprintf (stderr, "ddsi_rdata_new failed at offset=%" PRIu32 "\n", offset);
    exit (2);
  }

  struct ddsi_rsample_info si;
  memset (&si, 0, sizeof (si));
  si.seq = seq;
  si.size = sample_size;
  si.fragsize = 1;

  /* Gaps remain between every pair, so completion is a test failure. */
  if (ddsi_defrag_rsample (defrag, rdata, &si) != NULL) {
    fprintf (stderr, "unexpected sample completion at offset=%" PRIu32 "\n", offset);
    exit (3);
  }
  ddsi_rmsg_commit (rmsg);
}

int main (int argc, char **argv)
{
  size_t total = 250000;
  if (argc == 2) {
    char *end = NULL;
    const unsigned long long v = strtoull (argv[1], &end, 10);
    if (end == argv[1] || *end != '\0' || v == 0 || v > 1000000) {
      fprintf (stderr, "usage: %s [1..1000000 fragments]\n", argv[0]);
      return 64;
    }
    total = (size_t) v;
  } else if (argc != 1) {
    fprintf (stderr, "usage: %s [1..1000000 fragments]\n", argv[0]);
    return 64;
  }

  const uint64_t span = 2 * (uint64_t) total + 2;
  assert (span <= UINT32_MAX);
  const uint32_t sample_size = (uint32_t) span;
  const ddsi_seqno_t seq = 7;
  ddsrt_log_cfg_t logcfg;
  memset (&logcfg, 0, sizeof (logcfg));

  /* These are the 11.0.1 default receive-buffer settings. */
  struct ddsi_rbufpool *pool =
    ddsi_rbufpool_new (&logcfg, UINT32_C (1048576), UINT32_C (131072));
  struct ddsi_defrag *defrag =
    ddsi_defrag_new (&logcfg, DDSI_DEFRAG_DROP_LATEST, 16);
  if (pool == NULL || defrag == NULL) {
    fprintf (stderr, "initialization failed\n");
    return 2;
  }

  report ("baseline", 0, defrag);
  size_t next_report = 1;
  for (size_t i = 0; i < total; i++) {
    add_sparse_fragment (pool, defrag, seq, sample_size, (uint32_t) (2 * i));
    const size_t inserted = i + 1;
    if (inserted == next_report || inserted == total) {
      report ("growth", inserted, defrag);
      if (next_report < 1000)
        next_report *= 10;
      else if (next_report < total / 2)
        next_report *= 2;
      else
        next_report = total;
    }
  }

  const size_t before_stop = interval_count (defrag);
  usleep (250000);
  report ("stopped_250ms", total, defrag);
  if (interval_count (defrag) != before_stop) {
    fprintf (stderr, "intervals changed without input or cleanup signal\n");
    return 4;
  }

  /* Receive path calls this same operation for GAP and for a HEARTBEAT
     that establishes all sequence numbers through seq as unavailable. */
  ddsi_defrag_notegap (defrag, 1, seq + 1);
  report ("after_gap_or_heartbeat", total, defrag);
  if (interval_count (defrag) != 0 || sample_count (defrag) != 0) {
    fprintf (stderr, "GAP/HEARTBEAT-equivalent cleanup failed\n");
    return 5;
  }

  /* Refill a smaller tree, then model proxy-writer deletion/teardown. */
  const size_t refill = total < 1000 ? total : 1000;
  for (size_t i = 0; i < refill; i++)
    add_sparse_fragment (pool, defrag, seq + 1, sample_size, (uint32_t) (2 * i));
  report ("before_writer_delete", refill, defrag);
  ddsi_defrag_free (defrag);
  printf ("phase=after_writer_delete inserted=%zu samples=0 intervals=0"
          " rss_bytes=%" PRIu64 " malloc_in_use_bytes=%" PRIu64 "\n",
          refill, current_rss_bytes (), malloc_in_use_bytes ());
  ddsi_rbufpool_free (pool);
  printf ("phase=after_teardown inserted=%zu samples=0 intervals=0"
          " rss_bytes=%" PRIu64 " malloc_in_use_bytes=%" PRIu64 "\n",
          refill, current_rss_bytes (), malloc_in_use_bytes ());
  return 0;
}
