//! Tiffin USB router (Tiffin `docs/usb-router.md`). Security-critical.
//!
//! Carries frames between the host and detached apps over HID interface 0. The
//! host addresses an app by its verified app id (optionally pinned to an
//! identity prefix); the router looks the target up in the key service's app table, so only
//! apps with a verified manifest granting `usb-frames` can receive frames, and a frame never
//! goes to a different app than the one named. An app id that two verified apps share (same
//! id, different developer keys) is refused as ambiguous unless the host pins the identity.
//! A reply is accepted only from the app the request was delivered to.
//!
//! Frame contents are never logged.

use std::collections::VecDeque;
use std::fmt::Write;

use tiffin_frames::{Decoded, MAX_PAYLOAD, Request, err_reply, ok_reply, page, reason};
use keystore_api::tiffin::{Identity, STATUS_BAD_MANIFEST, STATUS_NO_MANIFEST, STATUS_VERIFIED};
use num_traits::ToPrimitive;

/// Frames queued per app while it is busy.
const MAX_QUEUE: usize = 4;

/// The router's own reply. A payload larger than a frame takes is a bug on this side: answer
/// `toolarge` instead of panicking in the encoder, which would take USB down with it.
fn own_reply(seq: u32, payload: &[u8]) -> Vec<u8> {
    if payload.len() > MAX_PAYLOAD {
        log::error!("router: a {}-byte reply doesn't fit in a frame", payload.len());
        return err_reply(seq, reason::TOO_LARGE);
    }
    ok_reply(seq, payload)
}

struct Pending {
    seq: u32,
    payload: Vec<u8>,
}

struct Listener {
    pid: u8,
    waiting: Option<xous::MessageEnvelope>,
    queue: VecDeque<Pending>,
}

use keystore_api::tiffin::usb::Providers;

pub struct Router {
    /// Fixed until the next boot. Never change descriptors in a host session.
    pub(crate) usb: Providers,
    next_usb: Option<Providers>,
    /// RAM loads, even of the same identity, cannot claim an installed app's interface.
    pub(crate) stored_pids: Vec<u8>,
    keystore: Option<xous::CID>,
    /// The key service's app table with runtime flags. Boot entries never change (boot PIDs are
    /// never reassigned); the app manager reloads it after loading or unloading an app.
    apps: Option<Vec<(u8, Identity, bool)>>,
    listeners: Vec<Listener>,
    /// Requests delivered to an app and not yet answered: (seq, pid).
    outstanding: Vec<(u32, u8)>,
    /// App manager upload in progress (manager.rs).
    pub(crate) upload: Option<crate::manager::Upload>,
    /// A kept app being streamed into the store (manager.rs).
    pub(crate) stream: Option<crate::manager::Stream>,
    /// FIDO HID interface and user presence for apps (fido.rs).
    pub(crate) fido: crate::fido::FidoPort,
    /// The Ledger-compatible HID interface (when selected at boot) for the app holding it.
    pub(crate) ledger: crate::fido::HidPort,
    /// A manager request waiting for a touch (device setup or reset): (seq, payload).
    touch_op: Option<(u32, Vec<u8>)>,
    /// RAM limits of running apps, and apps that ended (manager.rs).
    pub(crate) watch: crate::manager::AppWatch,
    /// Error replies for requests to an app that ended, for the host (`take_ended_replies`).
    ended_replies: Vec<Vec<u8>>,
    /// The diagnostics log (diag.rs).
    pub(crate) log: crate::diag::LogRing,
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }

fn listener_index(listeners: &mut Vec<Listener>, pid: u8) -> usize {
    listeners.iter().position(|l| l.pid == pid).unwrap_or_else(|| {
        listeners.push(Listener { pid, waiting: None, queue: VecDeque::new() });
        listeners.len() - 1
    })
}

impl Router {
    pub fn new() -> Self {
        Router {
            usb: Providers::default(),
            next_usb: None,
            stored_pids: Vec::new(),
            keystore: None,
            apps: None,
            listeners: Vec::new(),
            outstanding: Vec::new(),
            upload: None,
            stream: None,
            fido: crate::fido::FidoPort::new(),
            ledger: crate::fido::HidPort::new(),
            touch_op: None,
            watch: Default::default(),
            ended_replies: Vec::new(),
            log: Default::default(),
        }
    }

    pub(crate) fn boot_usb(&mut self) {
        if let Some(roles) = self.next_usb() {
            self.usb = roles;
        } else {
            log::warn!("USB: no verified app store, keeping the router only");
        }
    }

    /// Verify images once per store change, never for every status refresh.
    fn next_usb(&mut self) -> Option<Providers> {
        if self.next_usb.is_none() {
            let page = self.keystore_store(keystore_api::tiffin::store_op::USB, |_| {}).ok()?;
            self.next_usb = Some(Providers::read(&page));
        }
        self.next_usb
    }

    fn provider(&mut self, pid: u8, owner: Option<[u8; 32]>, permission: u32) -> bool {
        self.stored_pids.contains(&pid) && self.load_apps().is_some_and(|apps| {
            apps.iter().any(|(p, id, _)| {
                *p == pid && id.verified() && Some(id.identity) == owner && id.permissions & permission != 0
            })
        })
    }

    pub(crate) fn fido_claim(&mut self, pid: u8) -> bool {
        self.provider(pid, self.usb.fido, tiffin_manifest::perm::FIDO)
            && self.fido.claim(pid, |p| self.stored_pids.contains(&p))
    }

    pub(crate) fn ledger_claim(&mut self, pid: u8) -> bool {
        self.provider(pid, self.usb.ledger, tiffin_manifest::perm::LEDGER_HID)
            && self.ledger.claim(pid, |p| self.stored_pids.contains(&p))
    }

    pub(crate) fn ticking(&self) -> bool { self.fido.active() || self.ledger.active() }

    /// `PresenceWait` from `pid`: a window is keyed by its PID and verified identity.
    pub(crate) fn presence_wait(&mut self, msg_opt: &mut Option<xous::MessageEnvelope>, pid: u8, now: u64) {
        let identity = self
            .load_apps()
            .and_then(|a| a.iter().find(|(p, id, _)| *p == pid && id.verified()).map(|(_, id, _)| id.identity));
        self.fido.presence_wait(msg_opt, pid, identity, now);
    }

    fn keystore_conn(&mut self) -> Option<xous::CID> {
        if self.keystore.is_none() {
            let xns = xous_names::XousNames::new().ok()?;
            self.keystore = xns.request_connection_blocking(bao1x_hal::board::KEYSTORE_SERVER_NAME).ok();
        }
        self.keystore
    }

    fn load_apps(&mut self) -> Option<&[(u8, Identity, bool)]> {
        if self.apps.is_none() {
            let conn = self.keystore_conn()?;
            let mem = xous::map_memory(None, None, 4096, xous::MemoryFlags::R | xous::MemoryFlags::W).ok()?;
            let sent = xous::send_message(
                conn,
                xous::Message::new_lend_mut(
                    keystore_api::Opcode::TiffinListApps.to_usize().unwrap(),
                    mem,
                    None,
                    xous::MemorySize::new(4096),
                ),
            );
            let table = keystore_api::tiffin::read_app_table_ex(unsafe { mem.as_slice() });
            xous::unmap_memory(mem).ok();
            match (sent, table) {
                (Ok(_), Some(t)) => {
                    log::info!("router: {} apps in the key service table", t.len());
                    self.apps = Some(t);
                }
                _ => {
                    log::warn!("router: no app table from the key service yet");
                    return None;
                }
            }
        }
        self.apps.as_deref()
    }

    pub(crate) fn app_table_ex(&mut self) -> Option<&[(u8, Identity, bool)]> { self.load_apps() }

    /// Read the key service's table again on next use (the manager changed it).
    pub(crate) fn reload_apps(&mut self) { self.apps = None; }

    /// Drops all router state for `pid`: a frame listen it is blocked in is handed back
    /// (status `REFUSED`), queued and unanswered frames are forgotten, and it gives up the FIDO
    /// interface and any wait for a press.
    /// The host gets an error reply (`app`) for each request the app had not answered, so it
    /// doesn't wait for one or send it again.
    pub(crate) fn forget(&mut self, pid: u8) {
        if let Some(i) = self.listeners.iter().position(|l| l.pid == pid) {
            let mut l = self.listeners.swap_remove(i);
            if let Some(mut msg) = l.waiting.take() {
                if let Some(mem) = msg.body.memory_message_mut() {
                    page::write(unsafe { mem.buf.as_slice_mut() }, page::REFUSED, 0, &[]);
                }
            }
            self.ended_replies.extend(l.queue.iter().map(|f| err_reply(f.seq, reason::APP)));
        }
        let ended = self.outstanding.iter().filter(|(_, p)| *p == pid).map(|(s, _)| err_reply(*s, reason::APP));
        self.ended_replies.extend(ended);
        self.outstanding.retain(|(_, p)| *p != pid);
        self.stored_pids.retain(|p| *p != pid);
        self.fido.forget(pid);
        self.ledger.forget(pid);
    }

    /// Replies for requests to apps that ended or were unloaded (`forget`), to send to the host.
    pub fn take_ended_replies(&mut self) -> Vec<Vec<u8>> { core::mem::take(&mut self.ended_replies) }

    pub(crate) fn keystore_register(
        &mut self,
        pid: u8,
        hash: &[u8; 64],
        manifest: &[u8],
    ) -> Result<[u8; 32], keystore_api::tiffin::RegisterResult> {
        use keystore_api::tiffin::{RegisterOp, RegisterResult};
        let conn = self.keystore_conn().ok_or(RegisterResult::NoAnswer)?;
        let mut mem = xous::map_memory(None, None, 4096, xous::MemoryFlags::R | xous::MemoryFlags::W)
            .map_err(|_| RegisterResult::NoAnswer)?;
        RegisterOp::request(unsafe { mem.as_slice_mut() }, pid, hash, manifest);
        let sent = xous::send_message(
            conn,
            xous::Message::new_lend_mut(
                keystore_api::Opcode::TiffinRegisterApp.to_usize().unwrap(),
                mem,
                None,
                xous::MemorySize::new(4096),
            ),
        );
        let (r, id) = RegisterOp::result(unsafe { mem.as_slice() });
        xous::unmap_memory(mem).ok();
        match (sent, r, id) {
            (Ok(_), RegisterResult::Ok, Some(id)) => Ok(id.identity),
            (Ok(_), r, _) => Err(r),
            _ => Err(RegisterResult::NoAnswer),
        }
    }

    /// One `TiffinStore` request (docs/app-store.md): `fill` writes the input; returns the page.
    pub(crate) fn keystore_store(
        &mut self,
        op: u8,
        fill: impl FnOnce(&mut [u8]),
    ) -> Result<Vec<u8>, keystore_api::tiffin::StoreResult> {
        use keystore_api::tiffin::{StoreResult, store_op, store_request, store_result};
        // BEGIN can reclaim an old version even if the following upload fails.
        if matches!(op, store_op::BEGIN | store_op::COMMIT | store_op::REMOVE) {
            self.next_usb = None;
        }
        let conn = self.keystore_conn().ok_or(StoreResult::NoAnswer)?;
        let mut mem = xous::map_memory(None, None, 4096, xous::MemoryFlags::R | xous::MemoryFlags::W)
            .map_err(|_| StoreResult::NoAnswer)?;
        let pg: &mut [u8] = unsafe { mem.as_slice_mut() };
        store_request(pg, op);
        fill(pg);
        let sent = xous::send_message(
            conn,
            xous::Message::new_lend_mut(
                keystore_api::Opcode::TiffinStore.to_usize().unwrap(),
                mem,
                None,
                xous::MemorySize::new(4096),
            ),
        );
        let out = unsafe { mem.as_slice::<u8>() }.to_vec();
        xous::unmap_memory(mem).ok();
        match (sent, store_result(&out)) {
            (Ok(_), StoreResult::Ok) => Ok(out),
            (Ok(_), r) => Err(r),
            _ => Err(StoreResult::NoAnswer),
        }
    }

    pub(crate) fn keystore_unregister(&mut self, pid: u8) {
        if let Some(conn) = self.keystore_conn() {
            xous::send_message(
                conn,
                xous::Message::new_blocking_scalar(
                    keystore_api::Opcode::TiffinUnregisterApp.to_usize().unwrap(),
                    pid as usize,
                    0,
                    0,
                    0,
                ),
            )
            .ok();
        }
    }

    /// Verified apps that may use frames.
    fn frame_app(&mut self, pid: u8) -> bool {
        self.load_apps().map_or(false, |apps| {
            apps.iter().any(|(p, id, _)| {
                *p == pid && id.verified() && id.permissions & tiffin_manifest::perm::USB_FRAMES != 0
            })
        })
    }

    fn deliver(outstanding: &mut Vec<(u32, u8)>, pid: u8, mut msg: xous::MessageEnvelope, f: Pending) {
        if let Some(mem) = msg.body.memory_message_mut() {
            let p: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
            page::write(p, page::FRAME, f.seq, &f.payload);
            outstanding.push((f.seq, pid));
        }
        // dropping msg returns the page to the app
    }

    /// `FrameListen` from an app: hand it the next frame, or keep the message until one comes.
    pub fn listen(&mut self, pid: Option<xous::PID>, mut msg: xous::MessageEnvelope) {
        let pid = match pid {
            Some(p) => p.get(),
            None => return,
        };
        let ok_page = msg.body.memory_message().map_or(false, |m| m.buf.len() >= page::LEN);
        if !ok_page || !self.frame_app(pid) {
            log::warn!("router: FrameListen refused for PID {} (needs usb-frames)", pid);
            return; // the client's status is still REFUSED
        }
        // the app protocol is listen, reply, listen: anything still open was abandoned
        self.outstanding.retain(|(_, p)| *p != pid);
        let i = listener_index(&mut self.listeners, pid);
        let (l, outstanding) = (&mut self.listeners[i], &mut self.outstanding);
        if l.waiting.is_some() {
            if let Some(mem) = msg.body.memory_message_mut() {
                page::write(unsafe { mem.buf.as_slice_mut() }, page::BUSY, 0, &[]);
            }
            return;
        }
        match l.queue.pop_front() {
            Some(f) => Self::deliver(outstanding, pid, msg, f),
            None => l.waiting = Some(msg),
        }
    }

    /// `FrameReply` from an app. Returns the frame for the host, if the reply is valid.
    pub fn reply(&mut self, pid: Option<xous::PID>, msg: &xous::MessageEnvelope) -> Option<Vec<u8>> {
        let pid = pid?.get();
        let mem = msg.body.memory_message()?;
        let p: &[u8] = unsafe { mem.buf.as_slice() };
        let (status, seq, payload) = page::read(p)?;
        let Some(i) = self.outstanding.iter().position(|(s, o)| *s == seq && *o == pid) else {
            log::warn!("router: PID {} replied to a frame it was not given", pid);
            return None;
        };
        self.outstanding.swap_remove(i);
        Some(if status == page::REPLY_OK { ok_reply(seq, payload) } else { err_reply(seq, reason::APP) })
    }

    /// A frame from the host at `now` (ms). Returns the frame to send back now, if any.
    pub fn host_frame(&mut self, d: Decoded, now: u64) -> Option<Vec<u8>> {
        let req = match d {
            Decoded::Bad { seq, reason } => return Some(err_reply(seq, reason)),
            Decoded::Frame(f) => match tiffin_frames::request(f) {
                Ok(r) => r,
                Err((seq, why)) => return Some(err_reply(seq, why)),
            },
        };
        let seq_in_use = self.outstanding.iter().any(|(s, _)| *s == req.seq)
            || self.listeners.iter().any(|l| l.queue.iter().any(|f| f.seq == req.seq))
            || self.touch_op.as_ref().map_or(false, |(s, _)| *s == req.seq);
        if seq_in_use {
            return Some(err_reply(req.seq, reason::BUSY));
        }
        if req.app_id == tiffin_frames::ROUTER {
            return self.router_request(&req, now);
        }
        let Some(apps) = self.load_apps() else { return Some(err_reply(req.seq, reason::NOT_READY)) };
        let matches: Vec<u8> = apps
            .iter()
            .filter(|(_, id, _)| {
                id.verified()
                    && id.permissions & tiffin_manifest::perm::USB_FRAMES != 0
                    && id.app_id() == req.app_id
                    && req.identity_prefix.as_ref().map_or(true, |p| hex(&id.identity).starts_with(p.as_str()))
            })
            .map(|(pid, _, _)| *pid)
            .collect();
        let pid = match matches.as_slice() {
            [] => return Some(err_reply(req.seq, reason::NO_APP)),
            [pid] => *pid,
            _ => return Some(err_reply(req.seq, reason::AMBIGUOUS)),
        };
        let Request { seq, payload, .. } = req;
        let i = listener_index(&mut self.listeners, pid);
        let (l, outstanding) = (&mut self.listeners[i], &mut self.outstanding);
        match l.waiting.take() {
            Some(msg) => Self::deliver(outstanding, pid, msg, Pending { seq, payload }),
            None if l.queue.len() < MAX_QUEUE => l.queue.push_back(Pending { seq, payload }),
            None => return Some(err_reply(seq, reason::BUSY)),
        }
        None
    }

    /// Requests to the router itself (target `-`). `apps`: the app table as text, one line
    /// per app: `pid status app_id version perms identity dev_key boot|runtime` (hex
    /// prefixes), then optional `ram:used:limit:peak` and `touch:seconds` (an open touch window).
    /// Bytes 0x10-0x2f first: the app manager, store, setup and backup (manager.rs).
    fn router_request(&mut self, req: &Request, now: u64) -> Option<Vec<u8>> {
        if matches!(req.payload.first(), Some(0x10..=0x2f)) {
            let Some(hold) = self.touch_needed(&req.payload) else {
                return Some(own_reply(req.seq, &self.manager_request(&req.payload)));
            };
            if self.touch_op.is_some() {
                return Some(ok_reply(req.seq, &[crate::manager::ST_TOUCH_BUSY]));
            }
            log::info!(
                "manager: {} waits for a {}",
                crate::manager::touch_op_name(&req.payload),
                if hold { "hold of PB1" } else { "touch" }
            );
            return match self.fido.presence_wait_self(now, hold) {
                Some(a) => Some(own_reply(req.seq, &self.manager_touched(&req.payload, a))),
                None => {
                    self.touch_op = Some((req.seq, req.payload.clone()));
                    None
                }
            };
        }
        if req.payload != b"apps" {
            return Some(err_reply(req.seq, reason::BAD_FRAME));
        }
        let limits = self.watch.limits.clone();
        let windows = self.fido.windows(now);
        let Some(apps) = self.load_apps() else { return Some(err_reply(req.seq, reason::NOT_READY)) };
        let mut text = String::new();
        for (pid, id, runtime) in apps {
            let status = match id.status {
                STATUS_VERIFIED => "verified",
                STATUS_NO_MANIFEST => "no-manifest",
                STATUS_BAD_MANIFEST => "bad-manifest",
                _ => "unknown",
            };
            let app_id = if id.verified() { id.app_id() } else { "-" };
            writeln!(
                text,
                "{} {} {} {} {:#x} {} {} {}",
                pid,
                status,
                app_id,
                id.app_version,
                id.permissions,
                hex(&id.identity[..8]),
                hex(&id.dev_pubkey[..8]),
                if *runtime { "runtime" } else { "boot" }
            )
            .ok();
            // RAM held, the app's limit (`-`: none declared) and the most it held, in bytes
            if let Some((used, peak)) = crate::manager::ram_of(*pid) {
                text.pop();
                let limit = limits.iter().find(|(p, _)| p == pid).map(|(_, l)| l.to_string());
                writeln!(text, " ram:{}:{}:{}", used, limit.as_deref().unwrap_or("-"), peak).ok();
            }
            if let Some((_, left)) = windows.iter().find(|(p, _)| p == pid) {
                text.pop();
                writeln!(text, " touch:{}", (left + 999) / 1000).ok();
            }
        }
        // apps that ended by themselves: "- stopped id version why bytes code identity restart"
        for s in &self.watch.stopped {
            let restart = match s.restart_at {
                Some(t) => format!("restart:{}", t.saturating_sub(self.watch.now) / 1000),
                None => "-".into(),
            };
            writeln!(
                text,
                "- stopped {} {} {} {} {} {} {}",
                s.app_id,
                s.version,
                crate::manager::why_name(s.why),
                s.bytes,
                s.code,
                hex(&s.identity[..8]),
                restart
            )
            .ok();
        }
        // the firmware: "- firmware version build", with " bench" for a bench build
        // (`manager::FIRMWARE_PROFILE`), and whether boot1 waits: "- bootwait 0|1"
        let id = crate::manager::firmware_id();
        let id = id.strip_prefix("tiffin-firmware ").unwrap_or(id);
        writeln!(text, "- firmware {}", id.strip_suffix(" release").unwrap_or(id)).ok();
        if let Ok(pg) = self.keystore_store(keystore_api::tiffin::store_op::BOOT, |pg| {
            pg[8] = keystore_api::tiffin::store_op::BOOT_CHECK
        }) {
            writeln!(text, "- bootwait {}", pg[8]).ok();
        }
        if let Some(next) = self.next_usb() {
            writeln!(text, "- usb {} {} {}", self.usb.mask(), next.mask(), (next != self.usb) as u8).ok();
        }
        // RAM a new app could be given: "- room bytes"
        if let Some(room) = self.ram_room() {
            writeln!(text, "- room {}", room).ok();
        }
        // 16 apps fit easily; never let the encoder's limit assert in this service
        text.truncate(tiffin_frames::MAX_PAYLOAD);
        Some(own_reply(req.seq, text.as_bytes()))
    }

    /// The reply to a manager request that waited for a touch, once the touch (or the timeout)
    /// came. Call after presence ticks.
    pub fn touch_answered(&mut self) -> Option<Vec<u8>> {
        let a = self.fido.take_self_answer()?;
        let (seq, payload) = self.touch_op.take()?;
        Some(own_reply(seq, &self.manager_touched(&payload, a)))
    }
}
