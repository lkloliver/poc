// Quantify the cost and lifetime of unauthenticated SPDP proxy participants.
// This intentionally reuses the in-process, deaf/mute receive fixture used by
// src/core/ddsi/tests/plist_leasedur.c.  It never transmits the crafted RTPS
// packets on a network.

#include <assert.h>
#include <inttypes.h>
#include <mach/mach.h>
#include <malloc/malloc.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dds/ddsrt/cdtors.h"
#include "dds/ddsrt/environ.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "dds/ddsi/ddsi_entity_index.h"
#include "dds/ddsi/ddsi_iid.h"
#include "dds/ddsi/ddsi_init.h"
#include "dds/ddsi/ddsi_thread.h"
#include "ddsi__entity_index.h"
#include "ddsi__protocol.h"
#include "ddsi__radmin.h"
#include "ddsi__receive.h"
#include "ddsi__tran.h"
#include "ddsi__vendor.h"

static struct ddsi_cfgst *cfgst;
static struct ddsi_domaingv gv;
static struct ddsi_rbufpool *rbufpool;

struct mem_snapshot {
  uint64_t rss;
  uint64_t malloc_in_use;
  uint64_t malloc_allocated;
};

static struct mem_snapshot mem_snapshot (void)
{
  struct mem_snapshot s = {0};
  mach_task_basic_info_data_t info;
  mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
  if (task_info (mach_task_self (), MACH_TASK_BASIC_INFO,
                 (task_info_t) &info, &count) == KERN_SUCCESS)
    s.rss = (uint64_t) info.resident_size;

  malloc_statistics_t stats;
  malloc_zone_statistics (malloc_default_zone (), &stats);
  s.malloc_in_use = (uint64_t) stats.size_in_use;
  s.malloc_allocated = (uint64_t) stats.size_allocated;
  return s;
}

static void append_u16be (unsigned char *buf, size_t *off, uint16_t x)
{
  buf[(*off)++] = (unsigned char) (x >> 8);
  buf[(*off)++] = (unsigned char) x;
}

static void append_u32be (unsigned char *buf, size_t *off, uint32_t x)
{
  buf[(*off)++] = (unsigned char) (x >> 24);
  buf[(*off)++] = (unsigned char) (x >> 16);
  buf[(*off)++] = (unsigned char) (x >> 8);
  buf[(*off)++] = (unsigned char) x;
}

static void append_parameter_header (unsigned char *buf, size_t *off,
                                     uint16_t id, uint16_t len)
{
  append_u16be (buf, off, id);
  append_u16be (buf, off, len);
}

static void make_prefix (uint32_t n, unsigned char prefix[12])
{
  // 07.07 is deliberately not a local Cyclone vendor prefix.  Eight varying
  // bytes give each injected participant a unique GUID prefix.
  prefix[0] = 7;
  prefix[1] = 7;
  prefix[2] = 0xa5;
  prefix[3] = 0x5a;
  prefix[4] = (unsigned char) (n >> 24);
  prefix[5] = (unsigned char) (n >> 16);
  prefix[6] = (unsigned char) (n >> 8);
  prefix[7] = (unsigned char) n;
  prefix[8] = (unsigned char) ~(n >> 24);
  prefix[9] = (unsigned char) ~(n >> 16);
  prefix[10] = (unsigned char) ~(n >> 8);
  prefix[11] = (unsigned char) ~n;
}

static size_t make_spdp (unsigned char buf[512], uint32_t n, bool dispose,
                         uint32_t rport)
{
  unsigned char prefix[12];
  make_prefix (n, prefix);
  size_t off = 0;

  memcpy (buf + off, "RTPS", 4); off += 4;
  buf[off++] = gv.config.protocol_version.major;
  buf[off++] = gv.config.protocol_version.minor;
  buf[off++] = 1;
  buf[off++] = DDSI_VENDORID_MINOR_ECLIPSE;
  memcpy (buf + off, prefix, sizeof (prefix)); off += sizeof (prefix);

  buf[off++] = DDSI_RTPS_SMID_DATA;
  buf[off++] = (unsigned char) (dispose ? 6 : 4); // inline-QoS + data, or data
  append_u16be (buf, &off, 0);                    // last submessage
  append_u16be (buf, &off, 0);                    // extra flags
  append_u16be (buf, &off, 16);                   // octets to inline QoS
  append_u32be (buf, &off, DDSI_ENTITYID_UNKNOWN);
  append_u32be (buf, &off, DDSI_ENTITYID_SPDP_BUILTIN_PARTICIPANT_WRITER);
  append_u32be (buf, &off, 0);
  append_u32be (buf, &off, dispose ? 2 : 1);

  if (dispose)
  {
    append_parameter_header (buf, &off, DDSI_PID_STATUSINFO, 4);
    append_u32be (buf, &off, DDSI_STATUSINFO_DISPOSE | DDSI_STATUSINFO_UNREGISTER);
    append_parameter_header (buf, &off, DDSI_PID_SENTINEL, 0);
  }

  // Encapsulation identifier is the wire value 0x0002.  The public macro is
  // host-endian adjusted because production code normally copies it directly.
  append_u16be (buf, &off, 2);
  append_u16be (buf, &off, 0);

  append_parameter_header (buf, &off, DDSI_PID_PARTICIPANT_GUID, 16);
  memcpy (buf + off, prefix, sizeof (prefix)); off += sizeof (prefix);
  append_u32be (buf, &off, DDSI_ENTITYID_PARTICIPANT);

  append_parameter_header (buf, &off, DDSI_PID_BUILTIN_ENDPOINT_SET, 4);
  append_u32be (buf, &off, DDSI_DISC_BUILTIN_ENDPOINT_SUBSCRIPTION_ANNOUNCER);

  append_parameter_header (buf, &off, DDSI_PID_PROTOCOL_VERSION, 4);
  buf[off++] = gv.config.protocol_version.major;
  buf[off++] = gv.config.protocol_version.minor;
  append_u16be (buf, &off, 0);

  append_parameter_header (buf, &off, DDSI_PID_VENDORID, 4);
  buf[off++] = 1;
  buf[off++] = DDSI_VENDORID_MINOR_ECLIPSE;
  append_u16be (buf, &off, 0);

  append_parameter_header (buf, &off, DDSI_PID_DEFAULT_UNICAST_LOCATOR, 24);
  append_u32be (buf, &off, DDSI_LOCATOR_KIND_UDPv4);
  append_u32be (buf, &off, rport);
  append_u32be (buf, &off, 0); append_u32be (buf, &off, 0); append_u32be (buf, &off, 0);
  buf[off++] = 127; buf[off++] = 0; buf[off++] = 0; buf[off++] = 1;

  append_parameter_header (buf, &off, DDSI_PID_METATRAFFIC_UNICAST_LOCATOR, 24);
  append_u32be (buf, &off, DDSI_LOCATOR_KIND_UDPv4);
  append_u32be (buf, &off, rport);
  append_u32be (buf, &off, 0); append_u32be (buf, &off, 0); append_u32be (buf, &off, 0);
  buf[off++] = 127; buf[off++] = 0; buf[off++] = 0; buf[off++] = 1;

  append_parameter_header (buf, &off, DDSI_PID_PARTICIPANT_LEASE_DURATION, 8);
  append_u32be (buf, &off, INT32_MAX);
  append_u32be (buf, &off, UINT32_MAX);
  append_parameter_header (buf, &off, DDSI_PID_SENTINEL, 0);
  assert (off <= 512);
  return off;
}

static void inject_spdp (struct ddsi_thread_state *thrst, uint32_t n,
                         bool dispose, const struct ddsi_network_packet_info *pktinfo)
{
  unsigned char pkt[512];
  const size_t size = make_spdp (pkt, n, dispose, gv.loc_meta_uc.port);
  struct ddsi_rmsg *rmsg = ddsi_rmsg_new (rbufpool);
  unsigned char *dst = (unsigned char *) DDSI_RMSG_PAYLOAD (rmsg);
  memcpy (dst, pkt, size);
  ddsi_rmsg_setsize (rmsg, (uint32_t) size);
  ddsi_handle_rtps_message (thrst, &gv, gv.data_conn_uc, NULL, rbufpool,
                            rmsg, size, pktinfo);
  ddsi_rmsg_commit (rmsg);
}

static uint32_t count_proxy_participants (void)
{
  uint32_t n = 0;
  struct ddsi_entity_enum_proxy_participant it;
  ddsi_entidx_enum_proxy_participant_init (&it, gv.entity_index);
  while (ddsi_entidx_enum_proxy_participant_next (&it) != NULL)
    n++;
  ddsi_entidx_enum_proxy_participant_fini (&it);
  return n;
}

static uint32_t wait_for_count (struct ddsi_thread_state *thrst, uint32_t expected,
                                dds_duration_t timeout)
{
  const dds_time_t end = dds_time () + timeout;
  uint32_t n;
  ddsi_thread_state_awake (thrst, &gv);
  do
  {
    n = count_proxy_participants ();
    if (n == expected)
      break;
    ddsi_thread_state_asleep (thrst);
    dds_sleepfor (DDS_MSECS (10));
    ddsi_thread_state_awake (thrst, &gv);
  } while (dds_time () < end);
  ddsi_thread_state_asleep (thrst);
  return n;
}

static void print_snapshot (const char *phase, uint32_t injected,
                            uint32_t proxy_count, struct mem_snapshot base)
{
  const struct mem_snapshot s = mem_snapshot ();
  const int64_t rss_delta = (int64_t) s.rss - (int64_t) base.rss;
  const int64_t in_use_delta = (int64_t) s.malloc_in_use - (int64_t) base.malloc_in_use;
  const double bytes_per_proxy = proxy_count == 0 ? 0.0 : (double) in_use_delta / proxy_count;
  printf ("METRIC phase=%s injected=%"PRIu32" proxies=%"PRIu32
          " rss=%"PRIu64" rss_delta=%"PRId64
          " malloc_in_use=%"PRIu64" malloc_in_use_delta=%"PRId64
          " malloc_allocated=%"PRIu64" bytes_per_proxy=%.2f\n",
          phase, injected, proxy_count, s.rss, rss_delta,
          s.malloc_in_use, in_use_delta, s.malloc_allocated, bytes_per_proxy);
  fflush (stdout);
}

static void setup (void)
{
  ddsrt_init ();
  ddsi_iid_init ();
  ddsi_thread_states_init ();
  const char *config = "";
  (void) ddsrt_getenv ("CYCLONEDDS_URI", &config);
  cfgst = ddsi_config_init (config, &gv.config, 0);
  assert (cfgst != NULL);
  ddsi_config_prep (&gv, cfgst);
  rbufpool = ddsi_rbufpool_new (&gv.logconfig, 131072, 65536);
  ddsi_init (&gv, NULL);
  ddsi_set_deafmute (&gv, true, true, DDS_INFINITY);
  ddsi_start (&gv);

  struct ddsi_thread_state * const thrst = ddsi_lookup_thread_state ();
  assert (thrst->state == DDSI_THREAD_STATE_LAZILY_CREATED);
  thrst->state = DDSI_THREAD_STATE_ALIVE;
  ddsrt_atomic_stvoidp (&thrst->gv, &gv);
}

static void teardown (void)
{
  ddsi_set_deafmute (&gv, false, false, DDS_INFINITY);
  struct ddsi_thread_state * const thrst = ddsi_lookup_thread_state ();
  thrst->state = DDSI_THREAD_STATE_LAZILY_CREATED;
  ddsi_stop (&gv);
  ddsi_fini (&gv);
  ddsi_rbufpool_free (rbufpool);
  ddsi_config_fini (cfgst);
  ddsi_iid_fini ();
  ddsi_thread_states_fini ();
  ddsrt_fini ();
}

int main (int argc, char **argv)
{
  uint32_t total = 5000;
  uint32_t batch = 500;
  uint32_t wait_seconds = 12;
  if (argc > 1) total = (uint32_t) strtoul (argv[1], NULL, 10);
  if (argc > 2) batch = (uint32_t) strtoul (argv[2], NULL, 10);
  if (argc > 3) wait_seconds = (uint32_t) strtoul (argv[3], NULL, 10);
  if (total == 0 || batch == 0 || wait_seconds < 11)
  {
    fprintf (stderr, "usage: %s [total>0] [batch>0] [wait_seconds>=11]\n", argv[0]);
    return 2;
  }

  setup ();
  struct ddsi_thread_state * const thrst = ddsi_lookup_thread_state ();
  struct ddsi_network_packet_info pktinfo;
  ddsi_conn_locator (gv.xmit_conns[0], &pktinfo.src);
  pktinfo.src.port = 1 + (gv.intf_xlocators[0].c.port % 65535);
  pktinfo.dst.kind = DDSI_LOCATOR_KIND_INVALID;
  pktinfo.if_index = 0;

  const struct mem_snapshot base = mem_snapshot ();
  print_snapshot ("baseline", 0, wait_for_count (thrst, 0, DDS_SECS (1)), base);

  for (uint32_t first = 1; first <= total; first += batch)
  {
    uint32_t last = first + batch - 1;
    if (last > total) last = total;
    for (uint32_t n = first; n <= last; n++)
    {
      inject_spdp (thrst, n, false, &pktinfo);
      // ddsi_rbufpool is intentionally finite.  Let dq.builtin return its
      // receive buffers instead of turning a tight in-process producer into a
      // measurement of fixture backpressure.
      if ((n % 100) == 0 || n == last)
      {
        const uint32_t paced_observed = wait_for_count (thrst, n, DDS_SECS (30));
        if (paced_observed != n)
        {
          fprintf (stderr, "ERROR expected %"PRIu32" proxy participants while pacing, observed %"PRIu32"\n",
                   n, paced_observed);
          teardown ();
          return 1;
        }
      }
    }
    const uint32_t observed = wait_for_count (thrst, last, DDS_SECS (30));
    print_snapshot ("alive", last, observed, base);
    if (observed != last)
    {
      fprintf (stderr, "ERROR expected %"PRIu32" proxy participants, observed %"PRIu32"\n",
               last, observed);
      teardown ();
      return 1;
    }
  }

  printf ("WAIT no input for %"PRIu32" seconds (default finite lease is 10 seconds)\n", wait_seconds);
  fflush (stdout);
  dds_sleepfor (DDS_SECS (wait_seconds));
  const uint32_t after_wait = wait_for_count (thrst, total, DDS_SECS (1));
  print_snapshot ("after_wait", total, after_wait, base);
  if (after_wait != total)
  {
    fprintf (stderr, "ERROR infinite-lease participants changed during no-input wait: %"PRIu32"\n",
             after_wait);
    teardown ();
    return 1;
  }

  for (uint32_t n = 1; n <= total; n++)
  {
    inject_spdp (thrst, n, true, &pktinfo);
    if ((n % 100) == 0 || n == total)
    {
      const uint32_t expected = total - n;
      const uint32_t paced_observed = wait_for_count (thrst, expected, DDS_SECS (30));
      if (paced_observed != expected)
      {
        fprintf (stderr, "ERROR expected %"PRIu32" proxy participants while disposing, observed %"PRIu32"\n",
                 expected, paced_observed);
        teardown ();
        return 1;
      }
    }
  }
  const uint32_t after_dispose = wait_for_count (thrst, 0, DDS_SECS (30));
  dds_sleepfor (DDS_SECS (2)); // allow queued GC reclamation to settle
  print_snapshot ("after_dispose", total, after_dispose, base);
  if (after_dispose != 0)
  {
    fprintf (stderr, "ERROR dispose left %"PRIu32" proxy participants\n", after_dispose);
    teardown ();
    return 1;
  }

  teardown ();
  print_snapshot ("after_teardown", total, 0, base);
  return 0;
}
