//! Victim: ordinary dust_dds application on domain 88.
//! TICK lines: tick, rss_kb, data (received samples). An external probe writer
//! (attack's real participant) measures executor liveness: data stalls while
//! ticks continue => executor hung/dead.

use dust_dds::{
    domain::domain_participant_factory::DomainParticipantFactory,
    infrastructure::{listener::NO_LISTENER, qos::QosKind, status::NO_STATUS, type_support::DdsType},
};
use std::time::{Duration as StdDuration, Instant};

const DOMAIN: i32 = 88;

#[derive(DdsType, Debug, Clone)]
pub struct Msg {
    #[dust_dds(key)]
    pub id: u32,
    pub text: String,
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
    let run_secs: u64 = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(60);
    let factory = DomainParticipantFactory::get_instance();
    let participant = factory
        .create_participant(DOMAIN, QosKind::Default, NO_LISTENER, NO_STATUS)
        .expect("participant");
    let topic = participant
        .create_topic::<Msg>("VulnData", "Msg", QosKind::Default, NO_LISTENER, NO_STATUS)
        .expect("topic");
    let subscriber = participant
        .create_subscriber(QosKind::Default, NO_LISTENER, NO_STATUS)
        .expect("subscriber");
    let mut reader = subscriber
        .create_datareader::<Msg>(&topic, QosKind::Default, NO_LISTENER, NO_STATUS)
        .expect("reader");

    eprintln!("VICTIM_UP domain={} pid={}", DOMAIN, std::process::id());

    let start = Instant::now();
    let mut tick: u64 = 0;
    let mut data: u64 = 0;
    while tick < run_secs {
        std::thread::sleep(StdDuration::from_secs(1));
        tick += 1;
        loop {
            match reader.read_next_sample() {
                Ok(sample) => {
                    if let Some(m) = sample.data {
                        data += 1;
                        eprintln!("VICTIM_DATA id={} text={}", m.id, m.text);
                    }
                }
                Err(_e) => break,
            }
        }
        println!("TICK tick={} rss_kb={} data={}", tick, vm_rss_kb(), data);
        use std::io::Write;
        std::io::stdout().flush().ok();
        let _ = start.elapsed();
    }
    eprintln!("victim done");
}
