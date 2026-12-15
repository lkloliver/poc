/*
 * Cyclone DDS 11.0.1 directed sequence-number PoC.
 *
 * This deliberately reuses the upstream receive_packet test fixture.  The
 * fixture creates a real local reader, a matching proxy writer and starts the
 * DDSI stack deaf/mute, so no packet can leave the process.  We then inject an
 * RTPS packet through ddsi_handle_rtps_message, just like the upstream test.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../src/core/ddsi/tests/receive_packet.c"

static const unsigned char writer_guid_octets[16] = {
  0x01, 0x01, 0x5c, 0x45, 0x1f, 0x8c, 0x14, 0xb5,
  0xdf, 0x19, 0xb3, 0xbd, 0x80, 0x00, 0x00, 0x02
};

static void put_u32le (unsigned char *p, uint32_t x)
{
  p[0] = (unsigned char) x;
  p[1] = (unsigned char) (x >> 8);
  p[2] = (unsigned char) (x >> 16);
  p[3] = (unsigned char) (x >> 24);
}

static size_t make_packet (unsigned char *buf, bool heartbeat_frag, uint64_t seq)
{
  static const unsigned char rtps_prefix[20] = {
    'R', 'T', 'P', 'S', 0x02, 0x03, 0x01, 0x10,
    0x01, 0x01, 0x5c, 0x45, 0x1f, 0x8c, 0x14, 0xb5,
    0xdf, 0x19, 0xb3, 0xbd
  };
  memcpy (buf, rtps_prefix, sizeof (rtps_prefix));
  unsigned char *p = buf + sizeof (rtps_prefix);

  if (!heartbeat_frag)
  {
    /* HEARTBEAT, little-endian, readerId UNKNOWN, matching writerId. */
    p[0] = DDSI_RTPS_SMID_HEARTBEAT;
    p[1] = DDSI_RTPS_SUBMESSAGE_FLAG_ENDIANNESS;
    p[2] = 28;
    p[3] = 0;
    memset (p + 4, 0, 4);
    memcpy (p + 8, writer_guid_octets + 12, 4);
    put_u32le (p + 12, 0);                    /* firstSN.high */
    put_u32le (p + 16, 1);                    /* firstSN.low */
    put_u32le (p + 20, (uint32_t) (seq >> 32));
    put_u32le (p + 24, (uint32_t) seq);
    put_u32le (p + 28, seq == 2 ? 2 : 1);     /* count */
    return 52;
  }
  else
  {
    /* HEARTBEAT_FRAG, little-endian, one advertised fragment. */
    p[0] = DDSI_RTPS_SMID_HEARTBEAT_FRAG;
    p[1] = DDSI_RTPS_SUBMESSAGE_FLAG_ENDIANNESS;
    p[2] = 24;
    p[3] = 0;
    memset (p + 4, 0, 4);
    memcpy (p + 8, writer_guid_octets + 12, 4);
    put_u32le (p + 12, (uint32_t) (seq >> 32));
    put_u32le (p + 16, (uint32_t) seq);
    put_u32le (p + 20, 1);                    /* lastFragmentNum */
    put_u32le (p + 24, 1);                    /* count */
    return 48;
  }
}

static void inject_packet (const unsigned char *packet, size_t size)
{
  struct ddsi_network_packet_info pktinfo;
  ddsi_conn_locator (gv.xmit_conns[0], &pktinfo.src);
  pktinfo.dst.kind = DDSI_LOCATOR_KIND_INVALID;
  pktinfo.if_index = 0;

  struct ddsi_rmsg *rmsg = ddsi_rmsg_new (rbufpool);
  unsigned char *buf = (unsigned char *) DDSI_RMSG_PAYLOAD (rmsg);
  memcpy (buf, packet, size);
  ddsi_rmsg_setsize (rmsg, (uint32_t) size);
  struct ddsi_thread_state * const thrst = ddsi_lookup_thread_state ();
  ddsi_handle_rtps_message (thrst, &gv, gv.data_conn_uc, NULL, rbufpool,
                            rmsg, size, &pktinfo);
  ddsi_rmsg_commit (rmsg);
}

static void add_reliable_reader (const ddsi_guid_t *existing_rdguid)
{
  struct ddsi_thread_state * const thrst = ddsi_lookup_thread_state ();
  ddsi_thread_state_awake (thrst, &gv);
  struct ddsi_reader * const existing =
    ddsi_entidx_lookup_reader_guid (gv.entity_index, existing_rdguid);
  if (existing == NULL)
    abort ();
  struct ddsi_participant * const pp =
    ddsi_entidx_lookup_participant_guid (gv.entity_index, &existing->c.pp->e.guid);
  if (pp == NULL)
    abort ();

  ddsi_guid_t reliable_rdguid;
  if (ddsi_generate_reader_guid (&reliable_rdguid, pp, existing->type) !=
      DDS_RETCODE_OK)
    abort ();
  dds_qos_t qos = ddsi_default_qos_reader;
  qos.present |= DDSI_QP_RELIABILITY;
  qos.reliability.kind = DDS_RELIABILITY_RELIABLE;
  struct ddsi_reader *reliable_rd;
  if (ddsi_new_reader (&reliable_rd, &reliable_rdguid, NULL, pp, "Q",
                       existing->type, &qos, &rhc.c, NULL, NULL, NULL) !=
      DDS_RETCODE_OK || reliable_rd == NULL)
    abort ();
  ddsi_thread_state_asleep (thrst);
}

static void print_proxy_state (const char *label, const ddsi_guid_t *wrguid)
{
  struct ddsi_thread_state * const thrst = ddsi_lookup_thread_state ();
  ddsi_thread_state_awake (thrst, &gv);
  struct ddsi_proxy_writer *pwr =
    ddsi_entidx_lookup_proxy_writer_guid (gv.entity_index, wrguid);
  if (pwr == NULL)
  {
    printf ("STATE %s proxy_writer=missing\n", label);
    ddsi_thread_state_asleep (thrst);
    return;
  }
  ddsrt_mutex_lock (&pwr->e.lock);
  printf ("STATE %s last_seq=%" PRIu64 " last_fragnum=%" PRIu32
          " have_seen_heartbeat=%u reorder_next=%" PRIu64
          " reliable_readers=%" PRIu32 "\n",
          label, pwr->last_seq, pwr->last_fragnum,
          (unsigned) pwr->have_seen_heartbeat,
          ddsi_reorder_next_seq (pwr->reorder), pwr->n_reliable_readers);
  ddsrt_mutex_unlock (&pwr->e.lock);
  fflush (stdout);
  ddsi_thread_state_asleep (thrst);
}

int main (int argc, char **argv)
{
  if (argc != 2 || (strcmp (argv[1], "heartbeat") != 0 &&
                    strcmp (argv[1], "heartbeatfrag") != 0 &&
                    strcmp (argv[1], "control") != 0))
  {
    fprintf (stderr, "usage: %s heartbeat|heartbeatfrag|control\n", argv[0]);
    return 2;
  }

  const bool heartbeat_frag = strcmp (argv[1], "heartbeatfrag") == 0;
  const bool control = strcmp (argv[1], "control") == 0;
  const bool established_session = heartbeat_frag || control;
  ddsi_guid_t rdguid = nullguid;
  ddsi_guid_t wrguid = ddsi_guid_from_octets (writer_guid_octets);
  receive_packet_init (&rdguid, &wrguid, true, 1);
  add_reliable_reader (&rdguid);
  if (getenv ("POC_TRACE") != NULL)
    dds_log_cfg_init (&gv.logconfig, gv.config.domainId,
                      DDS_LC_ERROR | DDS_LC_WARNING | DDS_LC_TRACE |
                      DDS_LC_TRAFFIC,
                      stderr, stderr);
  print_proxy_state ("initial", &wrguid);

  unsigned char packet[64];
  if (established_session)
  {
    const size_t baseline_size = make_packet (packet, false, 1);
    printf ("INJECT kind=heartbeat seq=1 baseline=true\n");
    fflush (stdout);
    inject_packet (packet, baseline_size);
    print_proxy_state ("after_baseline", &wrguid);
  }
  size_t size;
  if (!control)
  {
    size = make_packet (packet, heartbeat_frag, UINT64_MAX);
    printf ("INJECT kind=%s seq=%" PRIu64 "\n", argv[1], UINT64_MAX);
    fflush (stdout);
    inject_packet (packet, size);
    print_proxy_state ("after_high", &wrguid);
  }

  /* A subsequent well-formed heartbeat should recover state if the invalid
     high-bit value was rejected. */
  const uint64_t followup_seq = established_session ? 2 : 1;
  size = make_packet (packet, false, followup_seq);
  printf ("INJECT kind=heartbeat seq=%" PRIu64 " followup=true\n",
          followup_seq);
  fflush (stdout);
  inject_packet (packet, size);
  print_proxy_state ("after_valid_followup", &wrguid);
  if (getenv ("POC_TRACE") != NULL)
  {
    dds_sleepfor (DDS_MSECS (50));
    print_proxy_state ("after_ack_window", &wrguid);
  }

  receive_packet_fini ();
  return 0;
}
