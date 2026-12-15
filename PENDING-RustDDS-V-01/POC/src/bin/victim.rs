//! Victim process: an ordinary RustDDS application (domain 87, localhost).
//!
//! Prints its GUIDs (for targeted attacks), then reports once per second:
//! tick / VmRSS / user-data count / probe count. A stall of `probe` growth
//! while the tick thread continues proves the RTPS event loop is stuck.

use rustdds::with_key::{DataReader, DataWriter};
use rustdds::RTPSEntity;
use rustdds::{
  policy::{Durability, Reliability},
  Duration, DomainParticipant, Keyed, QosPolicyBuilder, TopicKind,
};
use serde::{Deserialize, Serialize};
use std::time::{Duration as StdDuration, Instant};

const DOMAIN: u16 = 87;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Msg {
  pub id: u32,
  pub text: String,
}

impl Keyed for Msg {
  type K = u32;
  fn key(&self) -> u32 {
    self.id
  }
}

fn vm_rss_kb() -> u64 {
  std::fs::read_to_string("/proc/self/status")
    .ok()
    .and_then(|s| {
      s.lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1).and_then(|n| n.parse().ok()))
    })
    .unwrap_or(0)
}

fn main() {
  env_logger::init();
  let run_secs: u64 = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(60);

  let dp = DomainParticipant::new(DOMAIN).expect("participant");
  let reliable_qos = QosPolicyBuilder::new()
    .reliability(Reliability::Reliable {
      max_blocking_time: Duration::from_secs(1),
    })
    .durability(Durability::Volatile)
    .build();

  let t_vuln = dp
    .create_topic("VulnData".to_string(), "Msg".to_string(), &reliable_qos, TopicKind::WithKey)
    .expect("topic VulnData");
  let t_echo = dp
    .create_topic("VulnEcho".to_string(), "Msg".to_string(), &reliable_qos, TopicKind::WithKey)
    .expect("topic VulnEcho");
  let t_probe = dp
    .create_topic("Probe".to_string(), "Msg".to_string(), &reliable_qos, TopicKind::WithKey)
    .expect("topic Probe");

  let subscriber = dp.create_subscriber(&reliable_qos).expect("subscriber");
  let mut vuln_reader = subscriber
    .create_datareader_cdr::<Msg>(&t_vuln, None)
    .expect("vuln reader");
  let publisher = dp.create_publisher(&reliable_qos).expect("publisher");
  let echo_writer = publisher
    .create_datawriter_cdr::<Msg>(&t_echo, None)
    .expect("echo writer");
  let mut probe_reader = subscriber
    .create_datareader_cdr::<Msg>(&t_probe, None)
    .expect("probe reader");

  {
    use rustdds_audit_poc_harness::entity_wire_bytes;
    use speedy::Writable;
    let ge = vuln_reader.guid();
    let ent = ge.entity_id.write_to_vec().unwrap();
    eprintln!(
      "VICTIM_READER_GUID={:?} ENTITY_HEX={}",
      ge,
      ent.iter().map(|b| format!("{:02x}", b)).collect::<String>()
    );
  }
  {
    use speedy::Writable;
    let ge = echo_writer.guid();
    let ent = ge.entity_id.write_to_vec().unwrap();
    eprintln!(
      "VICTIM_WRITER_GUID={:?} ENTITY_HEX={}",
      ge,
      ent.iter().map(|b| format!("{:02x}", b)).collect::<String>()
    );
  }
  eprintln!("VICTIM_UP domain={} pid={}", DOMAIN, std::process::id());

  let start = Instant::now();
  let mut tick: u64 = 0;
  let mut data_count: u64 = 0;
  let mut probe_count: u64 = 0;
  while tick < run_secs {
    std::thread::sleep(StdDuration::from_secs(1));
    tick += 1;
    while let Some(s) = vuln_reader.take_next_sample().expect("take vuln") {
      data_count += 1;
      match s.value() {
        rustdds::with_key::Sample::Value(m) => {
          eprintln!("VICTIM_DATA id={} text={}", m.id, m.text);
        }
        other => {
          eprintln!("VICTIM_DATA_NONVALUE {:?}", other);
        }
      }
    }
    while let Some(s) = probe_reader.take_next_sample().expect("take probe") {
      if matches!(s.value(), rustdds::with_key::Sample::Value(_)) {
        probe_count += 1;
      }
    }
    println!(
      "TICK tick={} rss_kb={} data={} probe={}",
      tick,
      vm_rss_kb(),
      data_count,
      probe_count
    );
    use std::io::Write;
    std::io::stdout().flush().ok();
  }
  eprintln!("victim done");
}
