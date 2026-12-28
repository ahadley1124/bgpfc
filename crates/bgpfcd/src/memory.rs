//! `show memory`: what bgpfcd's memory goes to.

use bgpfc_control::json::Json;
use bgpfc_rib::memory::{MemoryUse, Use};
use bgpfc_rpki::VrpSet;

use crate::control::Reply;

/// What the kernel says that the process has, in octets (`proc_pid_status(5)`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Process {
    /// In main memory now: `VmRSS`.
    pub(crate) resident: u64,
    /// The most that ever was: `VmHWM`.
    pub(crate) peak: u64,
    /// `VmSwap`.
    pub(crate) swapped: u64,
}

impl Process {
    pub(crate) fn now() -> std::io::Result<Process> {
        Ok(Process::read(&std::fs::read_to_string(
            "/proc/self/status",
        )?))
    }

    fn read(status: &str) -> Process {
        let of = |key: &str| {
            let line = status.lines().find_map(|l| l.strip_prefix(key));
            let kib = line.and_then(|l| l.split_whitespace().next());
            kib.and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) * 1024
        };
        Process {
            resident: of("VmRSS:"),
            peak: of("VmHWM:"),
            swapped: of("VmSwap:"),
        }
    }
}

/// `octets` in mebibytes, with one digit after the point.
fn mib(octets: u64) -> String {
    let tenths = octets.saturating_mul(10).saturating_add(1 << 19) >> 20;
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// The table: a line for what there is any of, what is not counted, and the process.
pub(crate) fn render(rib: &MemoryUse, vrps: Option<&VrpSet>, process: Process) -> Reply {
    let vrps = vrps.map_or(Use::default(), |v| Use {
        count: v.len(),
        octets: v.octets(),
    });
    let num = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    let all = rib.all().into_iter().chain([("vrps", vrps)]);
    let mut lines = vec![format!("{:<18} {:>12} {:>10}", "what", "count", "MiB")];
    let mut j = Json::new();
    j.begin_object().key("uses").begin_array();
    let mut counted = 0u64;
    for (name, one) in all.filter(|(_, one)| one.count > 0) {
        counted = counted.saturating_add(num(one.octets));
        let size = mib(num(one.octets));
        lines.push(format!("{name:<18} {:>12} {size:>10}", one.count));
        j.begin_object()
            .field_str("what", name)
            .field_num("count", num(one.count))
            .field_num("octets", num(one.octets))
            .end_object();
    }
    let rest = (process.resident + process.swapped).saturating_sub(counted);
    lines.push(format!("{:<18} {:>12} {:>10}", "other", "-", mib(rest)));
    lines.push(format!(
        "resident {} MiB, peak {} MiB, swapped {} MiB",
        mib(process.resident),
        mib(process.peak),
        mib(process.swapped)
    ));
    j.end_array()
        .field_num("other", rest)
        .field_num("resident", process.resident)
        .field_num("peak", process.peak)
        .field_num("swapped", process.swapped)
        .end_object();
    Reply {
        lines,
        json: j.finish(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rest_is_what_is_not_counted() {
        let status =
            "Name:\tbgpfcd\nVmHWM:\t  204800 kB\nVmRSS:\t  102400 kB\nVmSwap:\t    1024 kB\n";
        let rib = MemoryUse {
            destinations: Use {
                count: 1_000_000,
                octets: 40 << 20,
            },
            routes: Use {
                count: 3_000_000,
                octets: (24 << 20) + (1 << 19),
            },
            ..MemoryUse::default()
        };
        let reply = render(&rib, None, Process::read(status));
        assert_eq!(
            reply.lines,
            [
                "what                      count        MiB",
                "destinations            1000000       40.0",
                "routes                  3000000       24.5",
                "other                         -       36.5",
                "resident 100.0 MiB, peak 200.0 MiB, swapped 1.0 MiB",
            ]
        );
        assert_eq!(
            reply.json,
            "{\"uses\":[{\"what\":\"destinations\",\"count\":1000000,\"octets\":41943040},\
             {\"what\":\"routes\",\"count\":3000000,\"octets\":25690112}],\
             \"other\":38273024,\"resident\":104857600,\"peak\":209715200,\"swapped\":1048576}"
        );
    }

    #[test]
    fn it_takes_something_itself() {
        let now = Process::now().unwrap();
        assert!(now.resident > 0 && now.peak >= now.resident / 2);
        // More counted than there is: nothing is left, and nothing overflows.
        let rib = MemoryUse {
            routes: Use {
                count: 1,
                octets: usize::MAX,
            },
            ..MemoryUse::default()
        };
        assert_eq!(
            render(&rib, None, now).lines[2],
            "other                         -        0.0"
        );
    }
}
