//! Bao USB router (Bao `docs/usb-router.md`). Security-critical.
//!
//! Carries frames between the host and detached apps over the second CDC serial port (the
//! first is the console). The host addresses an app by its verified app id (optionally pinned to an
//! identity prefix); the router looks the target up in the key service's app table, so only
//! apps with a verified manifest granting `usb-frames` can receive frames, and a frame never
//! goes to a different app than the one named. An app id that two verified apps share (same
//! id, different developer keys) is refused as ambiguous unless the host pins the identity.
//! A reply is accepted only from the app the request was delivered to.
//!
//! Frame contents are never logged.

use std::collections::VecDeque;
use std::fmt::Write;

use bao_frames::{Decoded, Request, err_reply, ok_reply, page, reason};
use keystore_api::bao::{Identity, STATUS_BAD_MANIFEST, STATUS_NO_MANIFEST, STATUS_VERIFIED};
use num_traits::ToPrimitive;

/// Frames queued per app while it is busy.
const MAX_QUEUE: usize = 4;

struct Pending {
    seq: u32,
    payload: Vec<u8>,
}

struct Listener {
    pid: u8,
    waiting: Option<xous::MessageEnvelope>,
    queue: VecDeque<Pending>,
}

pub struct Router {
    keystore: Option<xous::CID>,
    /// The key service's app table; fixed for the boot (boot PIDs are never reassigned).
    apps: Option<Vec<(u8, Identity)>>,
    listeners: Vec<Listener>,
    /// Requests delivered to an app and not yet answered: (seq, pid).
    outstanding: Vec<(u32, u8)>,
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }

fn listener_index(listeners: &mut Vec<Listener>, pid: u8) -> usize {
    listeners.iter().position(|l| l.pid == pid).unwrap_or_else(|| {
        listeners.push(Listener { pid, waiting: None, queue: VecDeque::new() });
        listeners.len() - 1
    })
}

impl Router {
    pub fn new() -> Self { Router { keystore: None, apps: None, listeners: Vec::new(), outstanding: Vec::new() } }

    fn load_apps(&mut self) -> Option<&[(u8, Identity)]> {
        if self.apps.is_none() {
            let conn = match self.keystore {
                Some(c) => c,
                None => {
                    let xns = xous_names::XousNames::new().ok()?;
                    let c = xns.request_connection_blocking(bao1x_hal::board::KEYSTORE_SERVER_NAME).ok()?;
                    self.keystore = Some(c);
                    c
                }
            };
            let mem = xous::map_memory(None, None, 4096, xous::MemoryFlags::R | xous::MemoryFlags::W).ok()?;
            let sent = xous::send_message(
                conn,
                xous::Message::new_lend_mut(
                    keystore_api::Opcode::BaoListApps.to_usize().unwrap(),
                    mem,
                    None,
                    xous::MemorySize::new(4096),
                ),
            );
            let table = keystore_api::bao::read_app_table(unsafe { mem.as_slice() });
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

    /// Verified apps that may use frames.
    fn frame_app(&mut self, pid: u8) -> bool {
        self.load_apps().map_or(false, |apps| {
            apps.iter().any(|(p, id)| {
                *p == pid && id.verified() && id.permissions & bao_manifest::perm::USB_FRAMES != 0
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

    /// A frame from the host. Returns the frame to send back now, if any.
    pub fn host_frame(&mut self, d: Decoded) -> Option<Vec<u8>> {
        let req = match d {
            Decoded::Bad { seq, reason } => return Some(err_reply(seq, reason)),
            Decoded::Frame(f) => match bao_frames::request(f) {
                Ok(r) => r,
                Err((seq, why)) => return Some(err_reply(seq, why)),
            },
        };
        let seq_in_use = self.outstanding.iter().any(|(s, _)| *s == req.seq)
            || self.listeners.iter().any(|l| l.queue.iter().any(|f| f.seq == req.seq));
        if seq_in_use {
            return Some(err_reply(req.seq, reason::BUSY));
        }
        if req.app_id == bao_frames::ROUTER {
            return Some(self.router_request(&req));
        }
        let Some(apps) = self.load_apps() else { return Some(err_reply(req.seq, reason::NOT_READY)) };
        let matches: Vec<u8> = apps
            .iter()
            .filter(|(_, id)| {
                id.verified()
                    && id.permissions & bao_manifest::perm::USB_FRAMES != 0
                    && id.app_id() == req.app_id
                    && req.identity_prefix.as_ref().map_or(true, |p| hex(&id.identity).starts_with(p.as_str()))
            })
            .map(|(pid, _)| *pid)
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
    /// per detached app: `pid status app_id version perms identity dev_key` (hex prefixes).
    fn router_request(&mut self, req: &Request) -> Vec<u8> {
        if req.payload != b"apps" {
            return err_reply(req.seq, reason::BAD_FRAME);
        }
        let Some(apps) = self.load_apps() else { return err_reply(req.seq, reason::NOT_READY) };
        let mut text = String::new();
        for (pid, id) in apps {
            let status = match id.status {
                STATUS_VERIFIED => "verified",
                STATUS_NO_MANIFEST => "no-manifest",
                STATUS_BAD_MANIFEST => "bad-manifest",
                _ => "unknown",
            };
            let app_id = if id.verified() { id.app_id() } else { "-" };
            writeln!(
                text,
                "{} {} {} {} {:#x} {} {}",
                pid,
                status,
                app_id,
                id.app_version,
                id.permissions,
                hex(&id.identity[..8]),
                hex(&id.dev_pubkey[..8])
            )
            .ok();
        }
        // 16 apps fit easily; never let the encoder's limit assert in this service
        text.truncate(bao_frames::MAX_PAYLOAD);
        ok_reply(req.seq, text.as_bytes())
    }
}
