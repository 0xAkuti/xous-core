use std::borrow::BorrowMut;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, compiler_fence};
use std::sync::atomic::{AtomicPtr, Ordering};

use bao1x_hal::usb::driver::*;
use bao1x_hal::usb::utra::*;
use num_traits::*;
use usb_device::class_prelude::*;
use usb_device::device::UsbDevice;
use usb_device::prelude::*;
#[cfg(any(feature = "bench", not(feature = "board-dabao")))]
use usbd_serial::SerialPort;
use utralib::{AtomicCsr, utra};
use xous::Message;
#[cfg(not(feature = "board-dabao"))]
use xous_usb_hid::device::DeviceClass;
use xous_usb_hid::device::fido::RawFido;
#[cfg(not(feature = "board-dabao"))]
use xous_usb_hid::device::fido::RawFidoConfig;
use xous_usb_hid::device::fido::RawFidoReport;
use xous_usb_hid::device::keyboard::KeyboardLedsReport;
#[cfg(not(feature = "board-dabao"))]
use xous_usb_hid::device::keyboard::{NKROBootKeyboard, NKROBootKeyboardConfig};
use xous_usb_hid::page::Keyboard;
use xous_usb_hid::prelude::UsbHidClass;
#[cfg(not(feature = "board-dabao"))]
use xous_usb_hid::prelude::*;

use crate::api::Opcode;

/// Maximum packet size for serial - tied to the speed of the port (HS)
pub const SERIAL_MAX_PACKET_SIZE: usize = 512;

#[repr(align(32))]
pub struct Bao1xUsb<'a> {
    pub conn: xous::CID,
    pub csr: AtomicCsr<u32>,
    pub irq_csr: AtomicCsr<u32>,
    pub fido_tx_queue: RefCell<VecDeque<RawFidoReport>>,
    pub kbd_tx_queue: RefCell<VecDeque<Keyboard>>,
    pub irq_req: Option<UsbIrqReq>,
    pub wrapper: CorigineWrapper,
    pub device: UsbDevice<'a, CorigineWrapper>,
    pub class: Option<UsbHidClass<'a, CorigineWrapper, HidDevices<'a>>>,
    // storage for hid_packets to expatriate from the interrupt handler
    pub hid_packet: VecDeque<[u8; 64]>,
    #[cfg(any(feature = "bench", not(feature = "board-dabao")))]
    pub serial_port: SerialPort<'a, CorigineWrapper, [u8; 1024], [u8; 1024]>,
    /// Tiffin USB router (Tiffin `docs/usb-router.md`), over the vendor HID interface
    /// (`tiffin_hid`): frame bytes received in the interrupt handler, preallocated
    /// (`FRAMES_RX_CAP`) so the handler never allocates. Drained by `frames_take`.
    #[cfg(feature = "board-dabao")]
    pub frames_rx: VecDeque<u8>,
    /// Reports waiting to go to the host, sent as fast as the host takes them
    /// (`frames_pump`). Preallocated (`FRAMES_TX_CAP`).
    #[cfg(feature = "board-dabao")]
    pub frames_tx: VecDeque<[u8; crate::tiffin_hid::REPORT_LEN]>,
    /// The router, the HID interfaces apps declare, and the smart card reader.
    #[cfg(feature = "board-dabao")]
    pub functions: crate::functions::Functions<'a, CorigineWrapper>,
    /// Reports from the host on apps' HID interfaces, preallocated (`HID_RX_CAP`): interface
    /// (index in `functions.hids`), length, bytes. Drained by the main loop on `IrqHidRx`.
    #[cfg(feature = "board-dabao")]
    pub hid_rx: VecDeque<HidReport>,
    /// Reports for the host on apps' HID interfaces (`hid_pump`), preallocated (`HID_TX_CAP`).
    #[cfg(feature = "board-dabao")]
    pub hid_tx: VecDeque<HidReport>,
    /// Packets from the host on the smart card reader (`CCID_RX_CAP`), drained on `IrqCcidRx`.
    #[cfg(feature = "board-dabao")]
    pub ccid_rx: VecDeque<(usize, [u8; CCID_PACKET])>,
    /// Messages for the host on the reader (`ccid_pump`), one in flight at a time.
    #[cfg(feature = "board-dabao")]
    pub ccid_tx: VecDeque<(usize, [u8; crate::ccid::MAX_MESSAGE])>,
    /// Wallet mode: the frames interface also carries Ledger's framing (`demux`). Ledger
    /// reports from the host, preallocated (`LEDGER_RX_CAP`), drained by the main loop on
    /// `IrqLedgerRx`; replies go out through `frames_tx`.
    #[cfg(feature = "board-dabao")]
    pub ledger_rx: VecDeque<[u8; crate::tiffin_hid::REPORT_LEN]>,
    #[cfg(feature = "board-dabao")]
    pub demux: Option<crate::demux::Demux>,
    // holds one HS packet - must be statically allocated in IRQ handler. Valid length is
    // passed as part of the interrupt recovery message.
    pub serial_rx: [u8; SERIAL_MAX_PACKET_SIZE],
    // an error reporter for the double lock condition, which we need to figure out how to handle still.
    // used for debugging, the idea is to query this in userspace to try and pick up the double-lock problem
    // from the interrupt handler.
    pub double_lock: AtomicBool,
    pub led_state: KeyboardLedsReport,
    pub irq_serviced: AtomicBool,
    /// USB bus resets seen (user presence: a PROG press disconnects USB, `presence.rs`).
    pub resets: core::sync::atomic::AtomicU32,
}

impl<'a> Bao1xUsb<'a> {
    pub fn new(
        csr: AtomicCsr<u32>,
        irq_csr: AtomicCsr<u32>,
        cid: xous::CID,
        cw: CorigineWrapper,
        usb_alloc: &'a UsbBusAllocator<CorigineWrapper>,
        serial_number: &'a String,
        #[cfg(feature = "board-dabao")] sel: &keystore_api::tiffin::usb::Selection,
    ) -> Self {
        // Interface 0 always carries the router; with the Ledger channel it has Ledger's report
        // descriptor and the device Ledger's IDs. Then the apps' HID interfaces, then the reader,
        // in the order the selection gives (keystore_api::tiffin::usb::select). Bench CDC last.
        #[cfg(feature = "board-dabao")]
        let functions = {
            use crate::tiffin_hid::RawTiffin;
            let router = if sel.ledger.is_some() {
                RawTiffin::with(usb_alloc, crate::tiffin_hid::LEDGER_REPORT_DESCRIPTOR, "Tiffin frames and wallet")
            } else {
                RawTiffin::new(usb_alloc)
            };
            // descriptors live as long as the device: leaked once per enumeration
            let hids = sel
                .hid
                .iter()
                .map(|h| {
                    let d: &'static [u8] = Box::leak(h.descriptor.clone().into_boxed_slice());
                    RawTiffin::app(usb_alloc, d, h.info.input, hid_label(h.info.class))
                })
                .collect();
            let ccid = (!sel.applets.is_empty()).then(|| crate::ccid_class::Ccid::new(usb_alloc));
            crate::functions::Functions { router, hids, ccid }
        };
        #[cfg(feature = "board-dabao")]
        let class: Option<UsbHidClass<'a, CorigineWrapper, HidDevices<'a>>> = None;
        #[cfg(not(feature = "board-dabao"))]
        let class = Some(UsbHidClassBuilder::new()
            .add_device(NKROBootKeyboardConfig::default())
            .add_device(RawFidoConfig::default())
            .build(usb_alloc));

        // Allocating a class consumes endpoints even if it is never polled.
        #[cfg(any(feature = "bench", not(feature = "board-dabao")))]
        let serial_port = SerialPort::new_with_store(
            usb_alloc,
            [0u8; SERIAL_MAX_PACKET_SIZE * 2],
            [0u8; SERIAL_MAX_PACKET_SIZE * 2],
        );
        // HACK ALERT: due to a shortcoming in the usb-device implementation, inside the interrupt handler we
        // have to catch and parse SETUP-OUT sequences. Basically the driver assumes that the OUT endpoint is
        // always configured to trigger, but in our stack every time we have an OUT on EP0, we have to
        // set it up with the correct length. See the "TrbType::SetupPkt" arm of handle_event_inner()
        // for more details.
        //
        // In particular, Mass Storage has to handle a similar situation, so if adding a mass storage
        // interface, this hack has to be dealt with (and btw, there are not enough endpoints availbale
        // to concurrently add that in - you have to kick out one of the interfaces above to add mass
        // storage!)

        #[cfg(feature = "oem-baosec-lite")]
        let product = "Baosec-lite";
        #[cfg(all(feature = "board-baosec", not(feature = "oem-baosec-lite")))]
        let product = "Baosec";
        #[cfg(feature = "board-baosec")]
        let pid = 0x6198;
        #[cfg(feature = "board-baosec")]
        let (vid, manufacturer) = (0x1d50, "Baochip");
        // With the Ledger channel: Ledger's ids, so wallets find it. With a smart card reader
        // (and no Ledger channel): ids the CCID driver of pcsc-lite already lists (pid.codes
        // 1209:2702, the USB armory Mk II's open source token, which it drives without quirks),
        // as it only drives readers it lists. Hosts tell it from that device by the product name.
        #[cfg(feature = "board-dabao")]
        let (vid, pid, manufacturer, product) = if sel.ledger.is_some() {
            (0x2c97, 0x5011, "Ledger", "Tiffin Dabao")
        } else if !sel.applets.is_empty() {
            (0x1209, 0x2702, "Baochip", "Dabao")
        } else {
            (0x1d50, 0x6197, "Baochip", "Dabao")
        };
        let device = UsbDeviceBuilder::new(&usb_alloc, UsbVidPid(vid, pid))
            .manufacturer(manufacturer)
            .product(product)
            .serial_number(&serial_number)
            // this is *required* by the corigine stack
            .max_packet_size_0(64)
            .composite_with_iads()
            .build();

        Bao1xUsb {
            conn: cid,
            // safety: we created iframrange to have the exact same P&V mappings
            wrapper: cw,
            device,
            class,
            csr,
            irq_csr,
            fido_tx_queue: RefCell::new(VecDeque::new()),
            kbd_tx_queue: RefCell::new(VecDeque::new()),
            irq_req: None,
            hid_packet: VecDeque::with_capacity(4),
            #[cfg(any(feature = "bench", not(feature = "board-dabao")))]
            serial_port,
            #[cfg(feature = "board-dabao")]
            frames_rx: VecDeque::with_capacity(FRAMES_RX_CAP),
            #[cfg(feature = "board-dabao")]
            frames_tx: VecDeque::with_capacity(FRAMES_TX_CAP),
            #[cfg(feature = "board-dabao")]
            functions,
            #[cfg(feature = "board-dabao")]
            hid_rx: VecDeque::with_capacity(HID_RX_CAP),
            #[cfg(feature = "board-dabao")]
            hid_tx: VecDeque::with_capacity(HID_TX_CAP),
            #[cfg(feature = "board-dabao")]
            ccid_rx: VecDeque::with_capacity(CCID_RX_CAP),
            #[cfg(feature = "board-dabao")]
            ccid_tx: VecDeque::with_capacity(CCID_TX_CAP),
            #[cfg(feature = "board-dabao")]
            ledger_rx: VecDeque::with_capacity(if sel.ledger.is_some() { LEDGER_RX_CAP } else { 0 }),
            #[cfg(feature = "board-dabao")]
            demux: sel.ledger.map(|_| crate::demux::Demux::new()),
            serial_rx: [0u8; SERIAL_MAX_PACKET_SIZE],
            double_lock: AtomicBool::new(false),
            led_state: KeyboardLedsReport::default(),
            irq_serviced: AtomicBool::new(false),
            resets: core::sync::atomic::AtomicU32::new(0),
        }
    }

    #[allow(dead_code)]
    /// Used only when debugging the double lock problem
    pub fn double_lock_detected(&self) -> bool { self.double_lock.swap(false, Ordering::SeqCst) }

    pub fn init(&mut self) {
        // this has to be done in `main` because we're passing a pointer to the Box'd structure, which
        // the IRQ handler can freely and safely manipulate
        xous::claim_interrupt(
            utra::irqarray1::IRQARRAY1_IRQ,
            composite_handler,
            self as *mut Bao1xUsb as *mut usize,
        )
        .expect("couldn't claim irq");
        log::debug!("claimed IRQ with state at {:x}", self as *mut Bao1xUsb as usize);

        // enable both the corigine core IRQ and the software IRQ bit
        // software IRQ is used to initiate send/receive from software to the interrupt context
        self.irq_csr.wo(utra::irqarray1::EV_SOFT, 0);
        self.irq_csr.wo(utra::irqarray1::EV_EDGE_TRIGGERED, 0);
        self.irq_csr.wo(utra::irqarray1::EV_POLARITY, 0);

        self.wrapper.core().init(None);
        self.wrapper.core().start();
        self.wrapper.core().update_current_speed();

        // irq must me enabled without dependency on the hw lock
        self.irq_csr.wo(utra::irqarray1::EV_PENDING, 0xFFFF_FFFF);
        self.irq_csr.wo(utra::irqarray1::EV_ENABLE, CORIGINE_IRQ_MASK | SW_IRQ_MASK);
    }

    pub fn sw_irq(&mut self, request_type: UsbIrqReq) {
        self.irq_req = Some(request_type);
        self.irq_csr.wfo(utra::irqarray1::EV_SOFT_TRIGGER, SW_IRQ_MASK);
    }

    /// Process an unplug event - only valid on baosec, because dabao doesn't have a battery and unplugging
    /// it would power it down.
    #[cfg(all(feature = "board-baosec"))]
    pub fn unplug(&mut self) {
        // disable all interrupts so we can safely go through initialization routines
        self.irq_csr.wo(utra::irqarray1::EV_ENABLE, 0);

        self.wrapper.core().reset();
        self.wrapper.core().init(None);
        self.wrapper.core().start();
        self.wrapper.core().update_current_speed();

        // reset all shared data structures
        self.device.force_reset().ok();
        self.fido_tx_queue = RefCell::new(VecDeque::new());
        self.kbd_tx_queue = RefCell::new(VecDeque::new());
        self.irq_req = None;
        self.wrapper.event = None;
        self.wrapper.address_is_set.store(false, Ordering::SeqCst);
        self.wrapper.ep_out_ready = (0..bao1x_hal::usb::driver::CRG_EP_NUM + 1)
            .map(|_| std::sync::Arc::new(core::sync::atomic::AtomicBool::new(false)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        for ready in self.wrapper.ep_out_ready.iter() {
            ready.store(false, Ordering::SeqCst);
        }

        // re-enable IRQs
        self.irq_csr.wo(utra::irqarray1::EV_PENDING, 0xFFFF_FFFF);
        self.irq_csr.wo(utra::irqarray1::EV_ENABLE, CORIGINE_IRQ_MASK | SW_IRQ_MASK);
    }

    #[cfg(all(feature = "board-dabao", not(feature = "bench")))]
    pub fn serial_write_irq_safe(&mut self, _data: &[u8]) -> usb_device::Result<usize> {
        Err(UsbError::InvalidState)
    }

    #[cfg(all(feature = "board-dabao", not(feature = "bench")))]
    pub fn serial_flush_irq_safe(&mut self) -> usb_device::Result<()> { Err(UsbError::InvalidState) }

    /// Writes data to the USB CDC serial transmit buffer while preventing
    /// re-entry from the Corigine USB interrupt handler.
    ///
    /// `serial_port.write()` modifies the internal `usbd-serial` transmit
    /// buffer. The USB interrupt handler may call `UsbDevice::poll()`, which
    /// can flush and modify the same buffer when an IN transfer completes.
    ///
    /// Allowing those operations to run concurrently can corrupt the buffer's
    /// read and write positions and lead to an out-of-bounds access. Mask the
    /// Corigine interrupt only for the duration of the buffer update.
    ///
    /// Pending interrupt events are not cleared here. An event raised while
    /// the interrupt is masked remains pending and is processed after the
    /// previous interrupt-enable state is restored.
    #[cfg(any(feature = "bench", not(feature = "board-dabao")))]
    pub fn serial_write_irq_safe(&mut self, data: &[u8]) -> usb_device::Result<usize> {
        // IRQARRAY1 is currently dedicated to the Corigine USB implementation,
        // so this code assumes there are no concurrent writers to EV_ENABLE.
        // If another IRQARRAY1 user is added, access to EV_ENABLE must be
        // centralized or protected by an IRQ-safe synchronization mechanism.
        let previous_enable = self.irq_csr.r(utra::irqarray1::EV_ENABLE);

        self.irq_csr.wo(utra::irqarray1::EV_ENABLE, previous_enable & !CORIGINE_IRQ_MASK);

        compiler_fence(Ordering::SeqCst);

        let result = self.serial_port.write(data);

        compiler_fence(Ordering::SeqCst);

        self.irq_csr.wo(utra::irqarray1::EV_ENABLE, previous_enable);

        result
    }

    /// Runs `f` with the Corigine interrupt masked (see `serial_write_irq_safe`).
    #[cfg(feature = "board-dabao")]
    fn irq_masked<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let previous_enable = self.irq_csr.r(utra::irqarray1::EV_ENABLE);
        self.irq_csr.wo(utra::irqarray1::EV_ENABLE, previous_enable & !CORIGINE_IRQ_MASK);
        compiler_fence(Ordering::SeqCst);
        let r = f(self);
        compiler_fence(Ordering::SeqCst);
        self.irq_csr.wo(utra::irqarray1::EV_ENABLE, previous_enable);
        r
    }

    /// Takes the frame bytes received so far.
    #[cfg(feature = "board-dabao")]
    pub fn frames_take(&mut self) -> Vec<u8> { self.irq_masked(|u| u.frames_rx.drain(..).collect()) }

    /// Queues a frame for the host and starts sending. Returns false (and queues nothing) if
    /// the queue has no room for the whole frame.
    ///
    /// Only the interrupt handler writes reports (`frames_pump`): the driver's write turns
    /// USB interrupts back on, so calling it here would let the handler run inside this
    /// critical section. Here the queue is only appended to, with the interrupt masked, and
    /// the handler is kicked with a software interrupt.
    #[cfg(feature = "board-dabao")]
    pub fn frames_send(&mut self, frame: &[u8]) -> bool {
        let n = frame.len().div_ceil(crate::tiffin_hid::REPORT_DATA);
        let queued = self.irq_masked(|u| {
            if u.frames_tx.len() + n > FRAMES_TX_CAP {
                return false;
            }
            crate::tiffin_hid::to_reports(frame, &mut u.frames_tx);
            true
        });
        if queued {
            self.kick(UsbIrqReq::FramesTx);
        }
        queued
    }

    /// Queues Ledger reports for the host, all together so they never interleave with a
    /// frame's, and starts sending (as `frames_send`). False (nothing queued) if there is no
    /// room for all of them.
    #[cfg(feature = "board-dabao")]
    pub fn ledger_send(&mut self, reports: &[[u8; crate::tiffin_hid::REPORT_LEN]]) -> bool {
        let queued = self.irq_masked(|u| {
            if u.frames_tx.len() + reports.len() > FRAMES_TX_CAP {
                return false;
            }
            u.frames_tx.extend(reports.iter().copied());
            true
        });
        if queued {
            self.kick(UsbIrqReq::FramesTx);
        }
        queued
    }

    /// The next report the host sent on the Ledger interface.
    #[cfg(feature = "board-dabao")]
    pub fn ledger_take(&mut self) -> Option<[u8; crate::tiffin_hid::REPORT_LEN]> {
        self.irq_masked(|u| u.ledger_rx.pop_front())
    }

    /// Queues a report (at most 64 bytes) for the host on app HID interface `i` and starts
    /// sending (as `frames_send`). False if the queue is full.
    #[cfg(feature = "board-dabao")]
    pub fn hid_send(&mut self, i: usize, report: &[u8]) -> bool {
        let mut r = [0u8; crate::tiffin_hid::REPORT_LEN];
        let n = report.len().min(r.len());
        r[..n].copy_from_slice(&report[..n]);
        let queued = self.irq_masked(|u| {
            if u.hid_tx.len() >= HID_TX_CAP {
                return false;
            }
            u.hid_tx.push_back((i as u8, n as u8, r));
            true
        });
        if queued {
            self.kick(UsbIrqReq::HidTx);
        }
        queued
    }

    /// The next report from the host on an app HID interface.
    #[cfg(feature = "board-dabao")]
    pub fn hid_take(&mut self) -> Option<HidReport> { self.irq_masked(|u| u.hid_rx.pop_front()) }

    /// The next packet from the host on the reader.
    #[cfg(feature = "board-dabao")]
    pub fn ccid_take(&mut self) -> Option<Vec<u8>> {
        self.irq_masked(|u| u.ccid_rx.pop_front()).map(|(n, p)| p[..n].to_vec())
    }

    /// Queues a message for the host on the reader and starts sending. False if the queue is
    /// full.
    #[cfg(feature = "board-dabao")]
    pub fn ccid_send(&mut self, message: &[u8]) -> bool {
        let mut m = [0u8; crate::ccid::MAX_MESSAGE];
        let n = message.len().min(m.len());
        m[..n].copy_from_slice(&message[..n]);
        let queued = self.irq_masked(|u| {
            if u.ccid_tx.len() >= CCID_TX_CAP {
                return false;
            }
            u.ccid_tx.push_back((n, m));
            true
        });
        if queued {
            self.kick(UsbIrqReq::CcidTx);
        }
        queued
    }

    /// Asks the interrupt handler to send what is queued, and waits until it has taken the
    /// request (as for FidoTx). A request still untaken after a while is triggered again: a
    /// software interrupt that arrives together with a USB one must never leave this loop
    /// waiting for good.
    #[cfg(feature = "board-dabao")]
    fn kick(&mut self, req: UsbIrqReq) {
        self.sw_irq(req);
        let mut spins = 0u32;
        while !self.irq_serviced.load(Ordering::SeqCst) {
            xous::yield_slice();
            spins += 1;
            // the handler takes `irq_req` before it sets `irq_serviced`
            if spins % 64 == 0 && unsafe { core::ptr::read_volatile(&self.irq_req) }.is_some() {
                log::warn!("USB: send request not taken, triggering again");
                self.irq_csr.wfo(utra::irqarray1::EV_SOFT_TRIGGER, SW_IRQ_MASK);
            }
        }
        self.irq_serviced.store(false, Ordering::SeqCst);
    }

    /// Flushes the USB CDC serial transmit buffer without allowing the USB
    /// interrupt handler to access the same `usbd-serial` state concurrently.
    #[cfg(any(feature = "bench", not(feature = "board-dabao")))]
    pub fn serial_flush_irq_safe(&mut self) -> usb_device::Result<()> {
        let previous_enable = self.irq_csr.r(utra::irqarray1::EV_ENABLE);

        self.irq_csr.wo(utra::irqarray1::EV_ENABLE, previous_enable & !CORIGINE_IRQ_MASK);

        compiler_fence(Ordering::SeqCst);

        let result = self.serial_port.flush();

        compiler_fence(Ordering::SeqCst);

        self.irq_csr.wo(utra::irqarray1::EV_ENABLE, previous_enable);

        result
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UsbIrqReq {
    FidoTx,
    KbdTx,
    /// Tiffin USB router: send queued frame reports
    #[cfg(feature = "board-dabao")]
    FramesTx,
    /// Send queued reports on apps' HID interfaces
    #[cfg(feature = "board-dabao")]
    HidTx,
    /// Send the next queued message on the smart card reader
    #[cfg(feature = "board-dabao")]
    CcidTx,
}

/// A report on an app HID interface: its index in `Functions::hids`, its length, its bytes.
#[cfg(feature = "board-dabao")]
pub type HidReport = (u8, u8, [u8; crate::tiffin_hid::REPORT_LEN]);
#[cfg(feature = "board-dabao")]
pub const HID_RX_CAP: usize = 16;
#[cfg(feature = "board-dabao")]
pub const HID_TX_CAP: usize = 16;
/// One bulk packet at high speed.
#[cfg(feature = "board-dabao")]
pub const CCID_PACKET: usize = 512;
#[cfg(feature = "board-dabao")]
pub const CCID_RX_CAP: usize = 2;
#[cfg(feature = "board-dabao")]
pub const CCID_TX_CAP: usize = 4;

/// The interface name a computer shows for an app's HID interface.
#[cfg(feature = "board-dabao")]
fn hid_label(c: tiffin_manifest::usb::Class) -> &'static str {
    use tiffin_manifest::usb::Class;
    match c {
        Class::SecurityKey => "Security key",
        Class::Keyboard => "Keyboard",
        Class::Mouse => "Mouse",
        Class::MediaKeys => "Media keys",
        Class::Vendor => "Vendor HID",
    }
}

/// Ledger reports from the host buffered (an APDU of 255 bytes is 5 reports).
#[cfg(feature = "board-dabao")]
pub const LEDGER_RX_CAP: usize = 16;

pub const CORIGINE_IRQ_MASK: u32 = 0x1;
/// Frame bytes buffered between the interrupt handler and the main loop: two full frames.
#[cfg(feature = "board-dabao")]
pub const FRAMES_RX_CAP: usize = 2 * tiffin_frames::MAX_FRAME;
/// Reports queued for the host: two full frames.
#[cfg(feature = "board-dabao")]
pub const FRAMES_TX_CAP: usize = 2 * tiffin_frames::MAX_FRAME.div_ceil(crate::tiffin_hid::REPORT_DATA);

/// The xous-usb-hid interfaces: none on dabao (its own classes are in `functions`).
#[cfg(feature = "board-dabao")]
pub type HidDevices<'a> = frunk_core::hlist::HCons<RawFido<'a, CorigineWrapper>, frunk_core::hlist::HNil>;
#[cfg(not(feature = "board-dabao"))]
pub type HidDevices<'a> = frunk_core::hlist::HCons<
    RawFido<'a, CorigineWrapper>,
    frunk_core::hlist::HCons<NKROBootKeyboard<'a, CorigineWrapper>, frunk_core::hlist::HNil>,
>;

/// Sends queued frame reports while the controller has a free IN buffer. Called with the USB
/// interrupt masked or from the interrupt handler; a completed transfer raises the next
/// interrupt, which sends the rest.
#[cfg(feature = "board-dabao")]
fn frames_pump(usb: &mut Bao1xUsb) {
    while let Some(r) = usb.frames_tx.front() {
        match usb.functions.router.write_report(r) {
            Ok(()) => {
                usb.frames_tx.pop_front();
            }
            Err(_) => break, // WouldBlock: wait for the next interrupt
        }
    }
}
/// Sends queued reports on apps' HID interfaces, as `frames_pump`. A report for an interface
/// that is busy holds back the ones behind it.
#[cfg(feature = "board-dabao")]
fn hid_pump(usb: &mut Bao1xUsb) {
    while let Some((i, n, r)) = usb.hid_tx.front() {
        let Some(h) = usb.functions.hids.get_mut(*i as usize) else {
            usb.hid_tx.pop_front();
            continue;
        };
        match h.write_report(&r[..*n as usize]) {
            Ok(()) => {
                usb.hid_tx.pop_front();
            }
            Err(_) => break,
        }
    }
}

/// Sends the next queued reader message once the last one went out.
#[cfg(feature = "board-dabao")]
fn ccid_pump(usb: &mut Bao1xUsb) {
    let Some((n, m)) = usb.ccid_tx.front() else { return };
    match usb.functions.ccid.as_mut() {
        Some(c) => {
            if c.write(&m[..*n]).is_ok() {
                usb.ccid_tx.pop_front();
            }
        }
        None => usb.ccid_tx.clear(),
    }
}

pub const SW_IRQ_MASK: u32 = 0x2;

pub(crate) fn composite_handler(_irq_no: usize, arg: *mut usize) {
    let usb = unsafe { &mut *(arg as *mut Bao1xUsb) };

    // immediately clear the interrupt and re-enable it so we can catch an interrupt
    // that is generated while we are handling the interrupt.
    let pending = usb.irq_csr.r(utra::irqarray1::EV_PENDING);
    #[cfg(feature = "verbose-debug")]
    crate::println!("pending: {:x}, status: {:x}", pending, usb.irq_csr.r(utra::irqarray1::EV_STATUS),);
    // clear pending
    usb.irq_csr.wo(utra::irqarray1::EV_PENDING, 0xffff_ffff);
    // re-enable interrupts
    usb.irq_csr.wo(utra::irqarray1::EV_ENABLE, CORIGINE_IRQ_MASK | SW_IRQ_MASK);

    if (pending & CORIGINE_IRQ_MASK) != 0 {
        let status = usb.csr.r(USBSTS);
        #[cfg(feature = "verbose-debug")]
        crate::println!("crg status: {:x}", status);
        if (status & usb.csr.ms(USBSTS_SYSTEM_ERR, 1)) != 0 {
            crate::println!("System error");
            usb.csr.wfo(USBSTS_SYSTEM_ERR, 1);
            crate::println!("USBCMD: {:x}", usb.csr.r(USBCMD));
        } else if (status & usb.csr.ms(USBSTS_EINT, 1)) != 0 {
            usb.csr.wfo(USBSTS_EINT, 1);
            // clear IP
            usb.csr.rmwf(IMAN_IP, 1);

            loop {
                {
                    // #[cfg(feature = "verbose-debug")]
                    // crate::println!("getting event");
                    // scoping on the hardware lock to manipulate pointer states
                    let mut corigine_usb = match usb.wrapper.hw.try_lock() {
                        Ok(lock) => lock,
                        _ => {
                            crate::println!("double lock - this case is actually broken, stack will crash");
                            usb.double_lock.store(true, Ordering::SeqCst);
                            return;
                        }
                    };
                    let mut event = {
                        if corigine_usb.udc_event.evt_dq_pt.load(Ordering::SeqCst).is_null() {
                            // break;
                            crate::println!("null pointer in process_event_ring");
                            break;
                        }
                        let event_ptr = corigine_usb.udc_event.evt_dq_pt.load(Ordering::SeqCst) as usize;
                        match unsafe { (event_ptr as *mut EventTrbS).as_mut() } {
                            Some(ptr) => ptr,
                            None => {
                                break;
                            }
                        }
                    };
                    if event.dw3.cycle_bit() != corigine_usb.udc_event.ccs {
                        break;
                    }

                    // leaves a side-effect result of the CrgEvent inside the corigine_usb object
                    #[cfg(feature = "verbose-debug")]
                    crate::println!("handle inner");
                    if bao1x_hal::usb::driver::handle_event_inner(&mut corigine_usb, &mut event) {
                        crate::println!("~~~~~got reset~~~~");
                        usb.resets.fetch_add(1, Ordering::SeqCst);
                        // reset the ready state
                        for ready in usb.wrapper.ep_out_ready.iter() {
                            ready.store(false, Ordering::SeqCst);
                        }
                        usb.wrapper.address_is_set.store(false, Ordering::SeqCst);
                    }
                }

                let device = usb.device.borrow_mut();
                #[cfg(not(feature = "board-dabao"))]
                let class = &mut usb.class;
                #[cfg(any(feature = "bench", not(feature = "board-dabao")))]
                let serial = usb.serial_port.borrow_mut();
                #[cfg(feature = "bench")]
                let polled = device.poll(&mut [&mut usb.functions, serial]);
                #[cfg(all(feature = "board-dabao", not(feature = "bench")))]
                let polled = device.poll(&mut [&mut usb.functions]);
                #[cfg(not(feature = "board-dabao"))]
                let polled = device.poll(&mut [class.as_mut().unwrap(), serial as &mut dyn UsbClass<_>]);
                if polled {
                    #[cfg(any(feature = "bench", not(feature = "board-dabao")))]
                    if let Ok(count) = serial.read(&mut usb.serial_rx) {
                        xous::try_send_message(
                            usb.conn,
                            Message::new_scalar(Opcode::IrqSerialRx.to_usize().unwrap(), count, 0, 0, 0),
                        )
                        .ok();
                    }
                    #[cfg(feature = "board-dabao")]
                    {
                        let mut r = [0u8; crate::tiffin_hid::REPORT_LEN];
                        let mut got = usb.functions.router.read_report(&mut r).is_ok();
                        if got && usb.demux.as_mut().is_some_and(|d| d.route(&r) == crate::demux::Route::Ledger) {
                            got = false;
                            // never grow: a host that floods the interface loses reports
                            if usb.ledger_rx.len() < LEDGER_RX_CAP {
                                usb.ledger_rx.push_back(r);
                            }
                            xous::try_send_message(
                                usb.conn,
                                Message::new_scalar(Opcode::IrqLedgerRx.to_usize().unwrap(), 0, 0, 0, 0),
                            )
                            .ok();
                        }
                        if got {
                            // never grow: a host that floods the interface loses bytes, and
                            // the frame CRC catches the damage
                            let data = crate::tiffin_hid::report_data(&r);
                            let room = FRAMES_RX_CAP - usb.frames_rx.len();
                            usb.frames_rx.extend(data[..data.len().min(room)].iter().copied());
                            xous::try_send_message(
                                usb.conn,
                                Message::new_scalar(Opcode::IrqFramesRx.to_usize().unwrap(), 0, 0, 0, 0),
                            )
                            .ok();
                        }
                        // apps' HID interfaces: output reports for their holders
                        let mut any = false;
                        for (i, h) in usb.functions.hids.iter_mut().enumerate() {
                            let mut r = [0u8; crate::tiffin_hid::REPORT_LEN];
                            if let Ok(n) = h.read_report(&mut r) {
                                // never grow: a host that floods an interface loses reports
                                if usb.hid_rx.len() < HID_RX_CAP {
                                    usb.hid_rx.push_back((i as u8, n.min(r.len()) as u8, r));
                                }
                                any = true;
                            }
                        }
                        if any {
                            xous::try_send_message(
                                usb.conn,
                                Message::new_scalar(Opcode::IrqHidRx.to_usize().unwrap(), 0, 0, 0, 0),
                            )
                            .ok();
                        }
                        if let Some(c) = usb.functions.ccid.as_mut() {
                            let mut p = [0u8; CCID_PACKET];
                            if let Ok(n) = c.read(&mut p) {
                                if usb.ccid_rx.len() < CCID_RX_CAP {
                                    usb.ccid_rx.push_back((n.min(p.len()), p));
                                }
                                xous::try_send_message(
                                    usb.conn,
                                    Message::new_scalar(Opcode::IrqCcidRx.to_usize().unwrap(), 0, 0, 0, 0),
                                )
                                .ok();
                            }
                        }
                    }
                    #[cfg(not(feature = "board-dabao"))]
                    match class.as_mut().unwrap().device::<NKROBootKeyboard<_>, _>().read_report() {
                        Ok(l) => {
                            usb.led_state = l;
                        }
                        Err(e) => match e {
                            UsbError::WouldBlock => {}
                            _ => crate::println!("KEYB ERR: {:?}", e),
                        },
                    };
                    // It's illegal to allocate a Buffer in an interrupt context (because the operation is
                    // fallible), so we use a pre-allocated storage (usb.hid_packet) to
                    // pass the data to userspace, which is then notified with `IrqFidoRx`
                    // to read the stashed data
                    #[cfg(not(feature = "board-dabao"))]
                    if let Some(class) = class {
                        match class.device::<RawFido<'_, _>, _>().read_report() {
                            Ok(u2f_report) => {
                                // crate::println!("got report {:x?}", u2f_report);
                                usb.hid_packet.push_back(u2f_report.packet);
                                xous::try_send_message(
                                    usb.conn,
                                    Message::new_scalar(Opcode::IrqFidoRx.to_usize().unwrap(), 0, 0, 0, 0),
                                )
                                .ok();
                            }
                            Err(e) => match e {
                                UsbError::WouldBlock => {}
                                _ => crate::println!("U2F ERR: {:?}", e),
                            },
                        }
                    }
                }
                // a finished IN transfer frees a buffer for the next report or message
                #[cfg(feature = "board-dabao")]
                {
                    frames_pump(usb);
                    hid_pump(usb);
                    ccid_pump(usb);
                }
                {
                    // scoping on the hardware lock to manipulate pointer states
                    let mut hw_lock = usb.wrapper.core();
                    if hw_lock.udc_event.evt_dq_pt.load(Ordering::SeqCst)
                        == hw_lock.udc_event.evt_seg0_last_trb.load(Ordering::SeqCst)
                    {
                        hw_lock.udc_event.ccs = !hw_lock.udc_event.ccs;
                        // does this...go to null to end the transfer??
                        hw_lock.udc_event.evt_dq_pt = AtomicPtr::new(
                            hw_lock.udc_event.event_ring.vaddr.load(Ordering::SeqCst) as *mut EventTrbS,
                        );
                    } else {
                        hw_lock.udc_event.evt_dq_pt = AtomicPtr::new(unsafe {
                            hw_lock.udc_event.evt_dq_pt.load(Ordering::SeqCst).add(1)
                        });
                    }
                }
            }
            // update dequeue pointer
            usb.csr.wo(ERDPHI, 0);
            usb.csr.wo(
                ERDPLO,
                (usb.wrapper.core().udc_event.evt_dq_pt.load(Ordering::SeqCst) as u32 & 0xFFFF_FFF0)
                    | CRG_UDC_ERDPLO_EHB,
            );
            compiler_fence(Ordering::SeqCst);
        }
        if usb.csr.rf(IMAN_IE) != 0 {
            usb.csr.wo(IMAN, usb.csr.ms(IMAN_IE, 1) | usb.csr.ms(IMAN_IP, 1));
        }
    }
    // not `else`: a send request that arrives with a USB event is handled in the same call, as
    // its pending bit was just cleared with the other
    if (pending & SW_IRQ_MASK) != 0 {
        let composite = usb.class.as_mut();
        match usb.irq_req.take() {
            Some(UsbIrqReq::FidoTx) => {
                let Some(composite) = composite else {
                    usb.fido_tx_queue.borrow_mut().clear();
                    usb.irq_serviced.store(true, Ordering::SeqCst);
                    return;
                };
                let u2f = composite.device::<RawFido<'_, _>, _>();
                // you know, I'm not 100% sure we *can* write multiple reports without taking
                // another interrupt. But, in practice, we /should/ only ever get one event
                // and the VecDequeue structure lays the ground work to extend this to something
                // more flexible if we decide we need to handle multiple Tx queued events in a single
                // IRQ trigger.
                while let Some(u2f_msg) = usb.fido_tx_queue.borrow_mut().pop_front() {
                    u2f.write_report(&u2f_msg).ok();
                }
                usb.irq_serviced.store(true, Ordering::SeqCst);
            }
            #[cfg(feature = "board-dabao")]
            Some(UsbIrqReq::FramesTx) => {
                frames_pump(usb);
                usb.irq_serviced.store(true, Ordering::SeqCst);
            }
            #[cfg(feature = "board-dabao")]
            Some(UsbIrqReq::HidTx) => {
                hid_pump(usb);
                usb.irq_serviced.store(true, Ordering::SeqCst);
            }
            #[cfg(feature = "board-dabao")]
            Some(UsbIrqReq::CcidTx) => {
                ccid_pump(usb);
                usb.irq_serviced.store(true, Ordering::SeqCst);
            }
            // dabao has no keyboard interface (the Tiffin frames interface took its endpoints)
            #[cfg(feature = "board-dabao")]
            Some(UsbIrqReq::KbdTx) => {
                usb.kbd_tx_queue.borrow_mut().clear();
            }
            #[cfg(not(feature = "board-dabao"))]
            Some(UsbIrqReq::KbdTx) => {
                let keyboard = composite.unwrap().device::<NKROBootKeyboard<'_, _>, _>();
                usb.kbd_tx_queue.borrow_mut().make_contiguous();
                let kbd_events = usb.kbd_tx_queue.borrow().as_slices().0.to_vec();
                keyboard.write_report(kbd_events).ok();
                usb.kbd_tx_queue.borrow_mut().clear();
                keyboard.tick().ok();
            }
            None => (),
        }
    }
}
