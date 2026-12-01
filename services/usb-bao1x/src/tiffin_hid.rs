//! Tiffin USB router transport (Tiffin `docs/usb-router.md`): a vendor-defined raw HID interface,
//! 64-byte reports both ways, in place of the boot keyboard on dabao (the controller has
//! endpoint slots for only four interfaces' worth of endpoints).
//!
//! Each report carries up to 63 bytes of the frame byte stream: byte 0 is the number of
//! valid bytes (1-63), the rest is data, zero padded. Frames (`tiffin_frames`) are
//! reassembled from the stream and checked by their CRC, so a lost report only costs that
//! frame.

use usb_device::class_prelude::*;
use usb_device::{UsbError, control};

pub const REPORT_LEN: usize = 64;
pub const REPORT_DATA: usize = REPORT_LEN - 1;

/// Vendor usage page 0xFF42 ("B"), usage 1: Tiffin frames. 64-byte input and output reports,
/// no report IDs.
#[rustfmt::skip]
pub const TIFFIN_REPORT_DESCRIPTOR: &[u8] = &[
    0x06, 0x42, 0xFF, // Usage Page (Vendor 0xFF42)
    0x09, 0x01,       // Usage (Tiffin frames)
    0xA1, 0x01,       // Collection (Application)
    0x09, 0x20,       //   Usage (Data In)
    0x15, 0x00,       //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08,       //   Report Size (8)
    0x95, 0x40,       //   Report Count (64)
    0x81, 0x02,       //   Input (Data, Variable, Absolute)
    0x09, 0x21,       //   Usage (Data Out)
    0x15, 0x00,       //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08,       //   Report Size (8)
    0x95, 0x40,       //   Report Count (64)
    0x91, 0x02,       //   Output (Data, Variable, Absolute)
    0xC0,             // End Collection
];

/// Vendor usage page 0xFFA0, usage 1: the Ledger-compatible APDU interface (`ledger-compat`
/// builds). The same 64-byte reports; the app does Ledger's HID framing (channel, tag 0x05,
/// sequence) itself.
#[rustfmt::skip]
pub const LEDGER_REPORT_DESCRIPTOR: &[u8] = &[
    0x06, 0xA0, 0xFF, // Usage Page (Vendor 0xFFA0)
    0x09, 0x01,       // Usage (1)
    0xA1, 0x01,       // Collection (Application)
    0x09, 0x03,       //   Usage (Data In)
    0x15, 0x00,       //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08,       //   Report Size (8)
    0x95, 0x40,       //   Report Count (64)
    0x81, 0x08,       //   Input (Data, Array, Absolute, Wrap)
    0x09, 0x04,       //   Usage (Data Out)
    0x15, 0x00,       //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08,       //   Report Size (8)
    0x95, 0x40,       //   Report Count (64)
    0x91, 0x08,       //   Output (Data, Array, Absolute, Wrap)
    0xC0,             // End Collection
];

/// Reports the interface lets the controller hold at once. The driver's IN buffer is a ring of
/// eight 64-byte slots with no overflow check (`bao1x-hal` `get_app_buf_ptr`), so more than
/// eight unsent reports would overwrite each other; four leaves room for a missed completion.
const MAX_IN_FLIGHT: usize = 4;

/// A raw vendor HID interface (the Tiffin frames interface, and the Ledger-compatible one):
/// written directly on `usb-device`, so it sees its IN completions (`endpoint_in_complete`) and
/// paces reports by them. The xous-usb-hid classes don't expose completions.
pub struct RawTiffin<'a, B: UsbBus> {
    iface: InterfaceNumber,
    name: StringIndex,
    label: &'static str,
    descriptor: &'static [u8],
    ep_in: EndpointIn<'a, B>,
    ep_out: EndpointOut<'a, B>,
    in_flight: usize,
}

const HID_CLASS: u8 = 0x03;
const DESC_HID: u8 = 0x21;
const DESC_REPORT: u8 = 0x22;
const GET_REPORT: u8 = 0x01;
const GET_IDLE: u8 = 0x02;
const GET_PROTOCOL: u8 = 0x03;
const SET_REPORT: u8 = 0x09;
const SET_IDLE: u8 = 0x0A;
const SET_PROTOCOL: u8 = 0x0B;

impl<'a, B: UsbBus> RawTiffin<'a, B> {
    /// The Tiffin frames interface. Allocate before the other classes to get interface 0
    /// (bridge/99-dabao.rules; in `ledger-compat` builds the Ledger interface comes first).
    pub fn new(alloc: &'a UsbBusAllocator<B>) -> Self { Self::with(alloc, TIFFIN_REPORT_DESCRIPTOR, "Tiffin frames") }

    /// Another raw HID interface with 64-byte reports.
    pub fn with(alloc: &'a UsbBusAllocator<B>, descriptor: &'static [u8], label: &'static str) -> Self {
        RawTiffin {
            iface: alloc.interface(),
            name: alloc.string(),
            label,
            descriptor,
            ep_in: alloc.interrupt(REPORT_LEN as u16, 1),
            ep_out: alloc.interrupt(REPORT_LEN as u16, 1),
            in_flight: 0,
        }
    }

    /// Hands one report to the controller; `WouldBlock` while `MAX_IN_FLIGHT` are unsent.
    pub fn write_report(&mut self, report: &[u8; REPORT_LEN]) -> usb_device::Result<()> {
        if self.in_flight >= MAX_IN_FLIGHT {
            return Err(UsbError::WouldBlock);
        }
        self.ep_in.write(report)?;
        self.in_flight += 1;
        Ok(())
    }

    pub fn read_report(&mut self, report: &mut [u8; REPORT_LEN]) -> usb_device::Result<usize> {
        self.ep_out.read(report)
    }

    fn hid_descriptor(&self) -> [u8; 7] {
        let n = self.descriptor.len() as u16;
        // bcdHID 1.11, no country, one report descriptor
        [0x11, 0x01, 0x00, 0x01, DESC_REPORT, n as u8, (n >> 8) as u8]
    }

    fn ours(&self, req: &control::Request) -> bool {
        req.recipient == control::Recipient::Interface && req.index == u8::from(self.iface) as u16
    }
}

impl<B: UsbBus> UsbClass<B> for RawTiffin<'_, B> {
    fn get_configuration_descriptors(&self, w: &mut DescriptorWriter) -> usb_device::Result<()> {
        w.interface_alt(self.iface, usb_device::device::DEFAULT_ALTERNATE_SETTING, HID_CLASS, 0, 0, Some(self.name))?;
        w.write(DESC_HID, &self.hid_descriptor())?;
        w.endpoint(&self.ep_in)?;
        w.endpoint(&self.ep_out)
    }

    fn get_string(&self, index: StringIndex, _lang_id: u16) -> Option<&str> {
        (index == self.name).then_some(self.label)
    }

    fn reset(&mut self) { self.in_flight = 0; }

    fn control_in(&mut self, xfer: ControlIn<B>) {
        let req = *xfer.request();
        if !self.ours(&req) {
            return;
        }
        match req.request_type {
            control::RequestType::Standard if req.request == control::Request::GET_DESCRIPTOR => {
                match (req.value >> 8) as u8 {
                    DESC_REPORT => xfer.accept_with_static(self.descriptor).ok(),
                    DESC_HID => xfer.accept_with(&self.hid_descriptor()).ok(),
                    _ => None,
                };
            }
            control::RequestType::Class => {
                match req.request {
                    GET_REPORT => xfer.accept_with(&[0u8; REPORT_LEN]).ok(),
                    GET_IDLE => xfer.accept_with(&[0]).ok(),
                    GET_PROTOCOL => xfer.accept_with(&[1]).ok(),
                    _ => xfer.reject().ok(),
                };
            }
            _ => {}
        }
    }

    fn control_out(&mut self, xfer: ControlOut<B>) {
        let req = *xfer.request();
        if !self.ours(&req) || req.request_type != control::RequestType::Class {
            return;
        }
        match req.request {
            SET_IDLE | SET_PROTOCOL | SET_REPORT => xfer.accept().ok(),
            _ => xfer.reject().ok(),
        };
    }

    fn endpoint_in_complete(&mut self, addr: EndpointAddress) {
        if addr == self.ep_in.address() {
            self.in_flight = self.in_flight.saturating_sub(1);
        }
    }
}

/// Splits a frame into reports.
pub fn to_reports(frame: &[u8], out: &mut impl Extend<[u8; REPORT_LEN]>) {
    out.extend(frame.chunks(REPORT_DATA).map(|c| {
        let mut r = [0u8; REPORT_LEN];
        r[0] = c.len() as u8;
        r[1..1 + c.len()].copy_from_slice(c);
        r
    }));
}

/// The data bytes of a received report (empty if its length byte is out of range).
pub fn report_data(r: &[u8; REPORT_LEN]) -> &[u8] {
    let n = r[0] as usize;
    if (1..=REPORT_DATA).contains(&n) { &r[1..1 + n] } else { &[] }
}
