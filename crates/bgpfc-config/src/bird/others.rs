//! The options of every protocol but `bgp`.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bgpfc_filter::parse::Read;
use bgpfc_filter::{At, Filter, Net, Token, Value};

use super::Interface;
use super::password::Password;
use super::read::{Channel, Reader, Through};
use crate::ast::{BfdMethod, Key};

/// A route of a `static` protocol.
#[derive(Clone, Debug)]
pub(super) struct Route {
    pub(super) at: At,
    pub(super) net: Net,
    pub(super) to: To,
    /// The label that it is to have.
    pub(super) label: Option<u32>,
    /// What stands in braces after it.
    pub(super) with: Option<Arc<Filter>>,
}

/// Where a static route goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum To {
    /// Nowhere: the table alone has it.
    Nothing,
    Blackhole,
    Unreachable,
    Prohibit,
    Via(Vec<Hop>),
    /// With labels on what goes there.
    Recursive(IpAddr, Vec<u32>),
    /// The providers of an ASPA; none for `transit`.
    Providers(Vec<u32>),
}

/// A next hop of a static route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Hop {
    pub(super) gateway: Option<IpAddr>,
    pub(super) interface: Option<Arc<str>>,
    pub(super) weight: u32,
    /// The labels on what goes there.
    pub(super) labels: Vec<u32>,
    pub(super) onlink: bool,
    pub(super) bfd: bool,
}

/// `static`.
#[derive(Clone, Debug, Default)]
pub(super) struct Static {
    pub(super) routes: Vec<Route>,
    pub(super) check_link: bool,
}

/// `learn` of `kernel`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Learn {
    #[default]
    None,
    /// Those of other programs.
    Alien,
    /// The kernel's own too.
    All,
}

/// `kernel`.
#[derive(Clone, Debug, Default)]
pub(super) struct Kernel {
    pub(super) table: Option<u32>,
    pub(super) metric: Option<u32>,
    pub(super) persist: bool,
    pub(super) learn: Learn,
    /// `merge paths`: how many next hops at most.
    pub(super) paths: Option<u8>,
}

/// `direct`.
#[derive(Clone, Debug, Default)]
pub(super) struct Direct {
    pub(super) interfaces: Vec<Interface>,
    pub(super) check_link: bool,
    /// Options that there is nothing for here: their words and where.
    pub(super) not_here: Vec<(&'static str, At)>,
}

/// `rpki`.
#[derive(Clone, Debug, Default)]
pub(super) struct Rpki {
    pub(super) remote: Option<Arc<str>>,
    pub(super) port: Option<u16>,
    pub(super) local: Option<IpAddr>,
    /// Each with whether it is kept against what the cache says.
    pub(super) refresh: Option<(u32, bool)>,
    pub(super) retry: Option<(u32, bool)>,
    pub(super) expire: Option<(u32, bool)>,
    pub(super) least_version: Option<u32>,
    pub(super) most_version: Option<u32>,
    /// `ignore max length`.
    pub(super) any_length: bool,
    /// Whether there was a `transport`.
    has_transport: bool,
    /// `authentication md5` and its `password`.
    pub(super) password: Option<Key>,
}

/// The options of a BFD session.
#[derive(Clone, Debug, Default)]
pub(super) struct BfdOptions {
    pub(super) receive: Option<Duration>,
    pub(super) send: Option<Duration>,
    pub(super) idle: Option<Duration>,
    pub(super) passive: Option<(bool, At)>,
    pub(super) multiplier: Option<u32>,
    /// `authentication`: with what, and whether it is meticulous.
    pub(super) method: Option<(BfdMethod, bool)>,
    pub(super) passwords: Vec<Password>,
}

/// `bfd`.
#[derive(Clone, Debug, Default)]
pub(super) struct Bfd {
    pub(super) interfaces: Vec<(Vec<Interface>, BfdOptions)>,
    pub(super) multihop: Option<BfdOptions>,
    /// Sessions that no protocol asks for.
    pub(super) neighbors: Vec<BfdNeighbor>,
}

/// `neighbor` of `bfd`.
#[derive(Clone, Debug)]
pub(super) struct BfdNeighbor {
    pub(super) address: IpAddr,
    pub(super) interface: Option<Arc<str>>,
    pub(super) local: Option<IpAddr>,
    pub(super) is_far: bool,
}

/// `mrt`.
#[derive(Clone, Debug, Default)]
pub(super) struct Mrt {
    pub(super) table: Option<Arc<str>>,
    pub(super) filter: Option<Through>,
    pub(super) file: Option<Arc<str>>,
    pub(super) period: Option<u32>,
}

/// `bmp`.
#[derive(Clone, Debug, Default)]
pub(super) struct Bmp {
    pub(super) station: Option<IpAddr>,
    pub(super) port: Option<u16>,
    pub(super) before: bool,
    pub(super) after: bool,
    pub(super) local: Option<At>,
}

/// `pipe`.
#[derive(Clone, Debug)]
pub(super) struct Pipe {
    /// `table` and `peer table`.
    pub(super) table: Option<Arc<str>>,
    pub(super) peer: Option<Arc<str>>,
    /// What goes from the second to the first, and the other way.
    pub(super) import: Through,
    pub(super) export: Through,
}

impl Default for Pipe {
    fn default() -> Pipe {
        Pipe {
            table: None,
            peer: None,
            import: Through::All,
            export: Through::All,
        }
    }
}

impl Reader<'_, '_> {
    /// The table that next hops are looked for in.
    pub(super) fn igp_table(&mut self) -> Read<()> {
        self.table_name(0)?;
        self.note(
            "next hops are looked for among the kernel's routes and the static ones of the \
             channel's table",
        );
        Ok(())
    }

    pub(super) fn static_option(
        &mut self,
        s: &mut Static,
        channels: &mut Vec<Channel>,
    ) -> Read<()> {
        if self.phrase("route")? {
            s.routes.push(self.route()?);
        } else if self.phrase("check link")? {
            s.check_link = self.switch()?;
        } else if self.phrase("igp table")? {
            self.igp_table()?;
        } else if !self.mpls_channel(channels)? && !self.channel(channels)? {
            return Err(self.p.words.unexpected("an option of a static protocol")?);
        }
        Ok(())
    }

    fn route(&mut self) -> Read<Route> {
        let at = self.p.words.last().clone();
        let Value::Net(net) = self.p.constant_term()? else {
            return Err(self.p.wrong("Prefix expected"));
        };
        let mut label = None;
        if self.phrase("mpls")? {
            let n = self.p.number()?;
            if n >= 1 << 20 {
                return Err(self.p.wrong("MPLS label must be less than 2^20"));
            }
            label = Some(n);
        }
        let ends = [
            ("drop", To::Blackhole),
            ("blackhole", To::Blackhole),
            ("reject", To::Unreachable),
            ("unreachable", To::Unreachable),
            ("prohibit", To::Prohibit),
            ("transit", To::Providers(Vec::new())),
        ];
        let mut to = None;
        for (word, end) in ends {
            if self.phrase(word)? {
                to = Some(end);
                break;
            }
        }
        let to = match to {
            Some(to) => to,
            None if self.phrase("recursive")? => {
                let to = self.address()?;
                let labels = if self.phrase("mpls")? {
                    self.stack()?
                } else {
                    Vec::new()
                };
                To::Recursive(to, labels)
            }
            None if self.phrase("providers")? => {
                let mut all = vec![self.p.number()?];
                while self.p.words.sign(",")? {
                    all.push(self.p.number()?);
                }
                To::Providers(all)
            }
            None => match self.hops()? {
                hops if hops.is_empty() => To::Nothing,
                hops => To::Via(hops),
            },
        };
        if matches!(to, To::Providers(_)) != matches!(net, Net::Aspa(_)) && to != To::Nothing {
            return Err(self.p.wrong("Provider settings available only for ASPA"));
        }
        // These say all there is, and packets do not go by them.
        let goes_nowhere = matches!(net, Net::Roa(..) | Net::Aspa(_) | Net::Flow(_));
        if goes_nowhere != (to == To::Nothing) && !matches!(to, To::Providers(_)) {
            return Err(self.p.wrong("Unexpected or missing nexthop/type"));
        }
        let with = if self.p.words.sign("{")? {
            Some(self.p.settings()?)
        } else {
            None
        };
        Ok(Route {
            at,
            net,
            to,
            label,
            with,
        })
    }

    /// After `mpls`: labels, the first one the outermost.
    fn stack(&mut self) -> Read<Vec<u32>> {
        let mut all = vec![self.p.number()?];
        while self.p.words.sign("/")? {
            all.push(self.p.number()?);
        }
        if all.len() > bgpfc_wire::encap::MAX_LABELS {
            let most = bgpfc_wire::encap::MAX_LABELS;
            return Err(self
                .p
                .wrong(format!("bgpfc has {most} labels on a packet at most")));
        }
        if all.iter().any(|l| *l >= 1 << 20) {
            return Err(self.p.wrong("MPLS label must be less than 2^20"));
        }
        Ok(all)
    }

    fn hops(&mut self) -> Read<Vec<Hop>> {
        let mut all: Vec<Hop> = Vec::new();
        loop {
            if self.phrase("via")? {
                let mut hop = Hop {
                    gateway: None,
                    interface: None,
                    weight: 1,
                    labels: Vec::new(),
                    onlink: false,
                    bfd: false,
                };
                match self.p.value()? {
                    Value::Text(t) => hop.interface = Some(t),
                    Value::Ip(a) => {
                        hop.gateway = Some(a);
                        if self.p.words.sign("%")? {
                            hop.interface = Some(self.p.name()?.into());
                        }
                    }
                    _ => return Err(self.p.wrong("String or IP address constant expected")),
                }
                all.push(hop);
                continue;
            }
            let Some(hop) = all.last_mut() else {
                return Ok(all);
            };
            if self.phrase("dev")? {
                hop.interface = Some(self.p.text()?);
            } else if self.phrase("weight")? {
                hop.weight = self.bounded(1, 256)?;
            } else if self.phrase("onlink")? {
                hop.onlink = self.hop_switch()?;
            } else if self.phrase("bfd")? {
                hop.bfd = self.hop_switch()?;
            } else if self.phrase("mpls")? {
                hop.labels = self.stack()?;
            } else {
                return Ok(all);
            }
            if hop.onlink && hop.bfd {
                let text = "Options 'bfd' and 'onlink' cannot be combined";
                return Err(self.p.wrong(text));
            }
        }
    }

    /// A switch of a next hop, after which more of them may come.
    fn hop_switch(&mut self) -> Read<bool> {
        let ends = match self.p.words.peek()? {
            Token::Word(w) => matches!(
                w.as_str(),
                "via" | "dev" | "weight" | "onlink" | "bfd" | "mpls"
            ),
            Token::Sign(s) => *s == "{" || *s == ";",
            _ => false,
        };
        if ends { Ok(true) } else { self.switch() }
    }

    pub(super) fn kernel_option(
        &mut self,
        k: &mut Kernel,
        channels: &mut Vec<Channel>,
    ) -> Read<()> {
        if self.phrase("kernel table")? {
            k.table = Some(self.p.number()?);
        } else if self.phrase("metric")? {
            k.metric = Some(self.p.number()?);
        } else if self.phrase("netlink rx buffer")? {
            self.p.number()?;
        } else if self.phrase("persist")? {
            k.persist = self.switch()?;
        } else if self.phrase("scan time")? {
            self.p.number()?;
            self.note("bgpfcd follows the kernel's notifications and needs no scans");
        } else if self.phrase("learn all")? {
            k.learn = Learn::All;
        } else if self.phrase("learn")? {
            k.learn = if self.switch()? {
                Learn::Alien
            } else {
                Learn::None
            };
        } else if self.phrase("graceful restart")? {
            self.switch()?;
            self.note("routes stay in the kernel for the neighbors with graceful restart");
        } else if self.phrase("merge paths")? {
            let on = if matches!(self.p.words.peek()?, Token::Word(w) if w == "limit") {
                true
            } else {
                self.switch()?
            };
            let most = if self.phrase("limit")? {
                self.bounded(1, 255)?
            } else {
                16
            };
            k.paths = on.then(|| u8::try_from(most).unwrap_or(u8::MAX));
        } else if !self.mpls_channel(channels)? && !self.channel(channels)? {
            return Err(self.p.words.unexpected("an option of a kernel protocol")?);
        }
        Ok(())
    }

    pub(super) fn device_option(&mut self) -> Read<()> {
        if self.phrase("scan time")? {
            self.p.number()?;
            self.note("bgpfcd follows the kernel's notifications and needs no scans");
            return Ok(());
        }
        if !self.phrase("interface")? {
            return Err(self.p.words.unexpected("an option of a device protocol")?);
        }
        self.interfaces()?;
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                if !self.phrase("preferred")? {
                    return Err(self.p.words.unexpected("PREFERRED")?);
                }
                self.address()?;
                self.p.words.expect(";")?;
            }
        }
        self.note("the address of a session is the one the kernel chooses, or `source address`");
        Ok(())
    }

    pub(super) fn direct_option(
        &mut self,
        d: &mut Direct,
        channels: &mut Vec<Channel>,
    ) -> Read<()> {
        if self.phrase("interface")? {
            d.interfaces.extend(self.interfaces()?);
        } else if self.phrase("check link")? {
            d.check_link = self.switch()?;
        } else if self.phrase("host")? {
            let at = self.p.words.last().clone();
            if self.switch()? {
                d.not_here.push(("host", at));
            }
        } else if self.phrase("prefix")? {
            let at = self.p.words.last().clone();
            if !self.switch()? {
                d.not_here.push(("prefix no", at));
            }
        } else if !self.channel(channels)? {
            return Err(self.p.words.unexpected("an option of a direct protocol")?);
        }
        Ok(())
    }

    pub(super) fn rpki_option(&mut self, r: &mut Rpki, channels: &mut Vec<Channel>) -> Read<()> {
        if self.phrase("remote")? {
            if r.remote.is_some() {
                return Err(self.p.wrong("Only one cache server per protocol allowed"));
            }
            r.remote = Some(match self.p.value()? {
                Value::Text(t) => t,
                Value::Ip(a) => a.to_string().into(),
                _ => return Err(self.p.wrong("String or IP address constant expected")),
            });
            if self.phrase("port")? {
                r.port = u16::try_from(self.bounded(0, 65535)?).ok();
            }
        } else if self.phrase("port")? {
            r.port = u16::try_from(self.bounded(0, 65535)?).ok();
        } else if self.phrase("local address")? {
            r.local = Some(self.address()?);
        } else if self.phrase("refresh")? {
            r.refresh = Some(self.interval(1, 86400)?);
        } else if self.phrase("retry")? {
            r.retry = Some(self.interval(1, 7200)?);
        } else if self.phrase("expire")? {
            r.expire = Some(self.interval(600, 172_800)?);
        } else if self.phrase("ignore max length")? {
            r.any_length = self.switch()?;
        } else if self.phrase("min version")? {
            r.least_version = Some(self.bounded(0, 2)?);
        } else if self.phrase("max version")? {
            r.most_version = Some(self.bounded(0, 2)?);
        } else if self.phrase("transport")? {
            self.transport(r)?;
        } else if !self.channel(channels)? {
            return Err(self.p.words.unexpected("an option of an rpki protocol")?);
        }
        Ok(())
    }

    fn interval(&mut self, least: u32, most: u32) -> Read<(u32, bool)> {
        let keep = self.phrase("keep")?;
        Ok((self.bounded(least, most)?, keep))
    }

    fn transport(&mut self, r: &mut Rpki) -> Read<()> {
        if r.has_transport {
            return Err(self
                .p
                .wrong("At the most one transport per protocol allowed"));
        }
        r.has_transport = true;
        if !self.phrase("tcp")? {
            return Err(self
                .p
                .wrong("bgpfc talks to caches over plain TCP alone (docs/config.md, `rpki`)"));
        }
        if !self.p.words.sign("{")? {
            return Ok(());
        }
        let mut is_signed = false;
        while !self.p.words.sign("}")? {
            if self.phrase("authentication none")? {
                is_signed = false;
            } else if self.phrase("authentication md5")? {
                is_signed = true;
            } else if self.phrase("password")? {
                // RFC 8210 §9.3: octets in hexadecimal digits as well, which BIRD does not take here.
                r.password = Some(Key(self.secret()?.into()));
            } else {
                return Err(self.p.words.unexpected("AUTHENTICATION or PASSWORD")?);
            }
            self.p.words.expect(";")?;
        }
        if is_signed != r.password.is_some() {
            let text = "Authentication and password options should be used together";
            return Err(self.p.wrong(text));
        }
        Ok(())
    }

    pub(super) fn bfd_option(&mut self, b: &mut Bfd) -> Read<()> {
        if self.phrase("interface")? {
            let of = self.interfaces()?;
            let with = if self.p.words.sign("{")? {
                self.bfd_options()?
            } else {
                BfdOptions::default()
            };
            b.interfaces.push((of, with));
        } else if self.phrase("multihop")? {
            b.multihop = Some(if self.p.words.sign("{")? {
                self.bfd_options()?
            } else {
                BfdOptions::default()
            });
        } else if self.phrase("neighbor")? {
            let one = self.bfd_neighbor()?;
            b.neighbors.push(one);
        } else if self.phrase("strict bind")? || self.phrase("zero udp6 checksum rx")? {
            self.switch()?;
        } else if self.phrase("express thread group")? {
            self.p.name()?;
        } else if self.phrase("accept")? {
            let kinds = ["ipv4", "ipv6", "direct", "multihop"].map(|k| (k, ()));
            while self.one_of(&kinds)?.is_some() {}
            self.note("only packets of the sessions there are, are taken");
        } else {
            return Err(self.p.words.unexpected("an option of a bfd protocol")?);
        }
        Ok(())
    }

    /// After `neighbor`.
    fn bfd_neighbor(&mut self) -> Read<BfdNeighbor> {
        let address = self.address()?;
        let interface = if self.p.words.sign("%")? {
            Some(self.p.name()?.into())
        } else if self.phrase("dev")? {
            Some(self.p.text()?)
        } else {
            None
        };
        let local = if self.phrase("local")? {
            Some(self.address()?)
        } else {
            None
        };
        let is_far = self.phrase("multihop")? && self.switch()?;
        if is_far && local.is_none() {
            let text = "Multihop neighbor requires specified local address";
            return Err(self.p.wrong(text));
        }
        if is_far && interface.is_some() {
            let text = "Neighbor cannot set both interface and multihop";
            return Err(self.p.wrong(text));
        }
        if local.is_some_and(|l| l.is_ipv4() != address.is_ipv4()) {
            return Err(self
                .p
                .wrong("a neighbor and `local` are of one kind of address"));
        }
        Ok(BfdNeighbor {
            address,
            interface,
            local,
            is_far,
        })
    }

    /// After `{`: the options of a session.
    pub(super) fn bfd_options(&mut self) -> Read<BfdOptions> {
        let mut o = BfdOptions::default();
        while !self.p.words.sign("}")? {
            if self.phrase("interval")? {
                o.receive = Some(self.time()?);
                o.send = o.receive;
            } else if self.phrase("min rx interval")? {
                o.receive = Some(self.time()?);
            } else if self.phrase("min tx interval")? {
                o.send = Some(self.time()?);
            } else if self.phrase("idle tx interval")? {
                o.idle = Some(self.time()?);
            } else if self.phrase("multiplier")? {
                o.multiplier = Some(self.bounded(1, 255)?);
            } else if self.phrase("passive")? {
                let at = self.p.words.last().clone();
                o.passive = Some((self.switch()?, at));
            } else if self.phrase("graceful")? {
            } else if self.phrase("authentication")? {
                let kinds = [
                    ("none", None),
                    ("simple", Some((BfdMethod::Simple, false))),
                    ("keyed md5", Some((BfdMethod::Md5, false))),
                    ("meticulous keyed md5", Some((BfdMethod::Md5, true))),
                    ("keyed sha1", Some((BfdMethod::Sha1, false))),
                    ("meticulous keyed sha1", Some((BfdMethod::Sha1, true))),
                ];
                o.method = match self.one_of(&kinds)? {
                    Some(kind) => kind,
                    None => return Err(self.p.words.unexpected("a kind of authentication")?),
                };
            } else if self.passwords(&mut o.passwords)? {
                if o.passwords.iter().any(|p| p.how.is_some()) {
                    let text = "Password algorithm option not available in BFD protocol";
                    return Err(self.p.wrong(text));
                }
            } else {
                return Err(self.p.words.unexpected("an option of a BFD session")?);
            }
            self.p.words.expect(";")?;
        }
        if o.method.is_some() == o.passwords.is_empty() {
            let text = "Authentication and password options should be used together";
            return Err(self.p.wrong(text));
        }
        Ok(o)
    }

    pub(super) fn mrt_option(&mut self, m: &mut Mrt) -> Read<()> {
        if self.phrase("table")? {
            m.table = Some(if matches!(self.p.words.peek()?, Token::Text(_)) {
                self.p.text()?
            } else {
                self.table_name(0)?
            });
        } else if matches!(self.p.words.peek()?, Token::Word(w) if w == "filter" || w == "where") {
            m.filter = self.through()?;
        } else if self.phrase("filename")? {
            m.file = Some(self.p.text()?);
        } else if self.phrase("period")? {
            m.period = Some(self.p.number()?);
        } else if self.phrase("always add path")? {
            self.switch()?;
        } else {
            return Err(self.p.words.unexpected("an option of an mrt protocol")?);
        }
        Ok(())
    }

    pub(super) fn bmp_option(&mut self, b: &mut Bmp) -> Read<()> {
        if self.phrase("station address")? {
            loop {
                if self.phrase("ip")? {
                    b.station = Some(self.address()?);
                } else if self.phrase("port")? {
                    b.port = u16::try_from(self.bounded(1, 65535)?).ok();
                } else {
                    break;
                }
            }
        } else if self.phrase("local address")? {
            b.local = Some(self.p.words.last().clone());
            self.address()?;
        } else if self.phrase("system description")? || self.phrase("system name")? {
            self.p.text()?;
            self.note("the station is told the host name and the version of bgpfcd");
        } else if self.phrase("monitoring rib in pre_policy")? {
            b.before = self.switch()?;
        } else if self.phrase("monitoring rib in post_policy")? {
            b.after = self.switch()?;
        } else if self.phrase("tx buffer limit")? {
            self.p.number()?;
            self.note("the queue to a station has a size of its own");
        } else {
            return Err(self.p.words.unexpected("an option of a bmp protocol")?);
        }
        Ok(())
    }

    /// The two tables of a pipe, if they are known.
    fn pipe_ends(&self, p: &Pipe) -> Read<()> {
        let (Some(table), Some(peer)) = (&p.table, &p.peer) else {
            return Ok(());
        };
        let kind = |name: &str| self.p.symbols.get(name);
        Err(self.p.wrong(if table == peer {
            "Primary table and peer table must be different"
        } else if kind(table) != kind(peer) {
            "Primary table and peer table must have the same type"
        } else {
            return Ok(());
        }))
    }

    /// Also of a template, as BIRD has it.
    pub(super) fn pipe_is_whole(&self, p: &Pipe) -> Read<()> {
        let what = match (&p.table, &p.peer) {
            (None, _) => "Primary",
            (_, None) => "Secondary",
            _ => return self.pipe_ends(p),
        };
        Err(self.p.wrong(format!("{what} routing table not specified")))
    }

    pub(super) fn pipe_option(&mut self, p: &mut Pipe) -> Read<()> {
        if self.phrase("peer table")? {
            p.peer = Some(self.table_name(0)?);
            self.pipe_ends(p)?;
        } else if self.phrase("table")? {
            p.table = Some(self.table_name(0)?);
        } else if self.phrase("max generation")? {
            // Of a route through more pipes than there may be tables.
            self.bounded(1, 254)?;
        } else if self.phrase("preference")? {
            self.p.number()?;
        } else if self.phrase("receive limit")? {
            return Err(self
                .p
                .wrong("Pipe protocol does not support receive limits"));
        } else {
            let limited = self.phrase("import limit")? || self.phrase("export limit")?;
            if limited {
                return match self.limit()? {
                    None => Ok(()),
                    Some(_) => Err(self.p.wrong("bgpfc has no limits for a `pipe`")),
                };
            }
            let side = if self.phrase("import")? {
                &mut p.import
            } else if self.phrase("export")? {
                &mut p.export
            } else {
                return Err(self.p.words.unexpected("an option of a pipe")?);
            };
            *side = self.expect_through()?;
        }
        Ok(())
    }
}
