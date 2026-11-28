//! Bao USB router transport (Bao `docs/usb-router.md`): a vendor-defined raw HID interface,
//! 64-byte reports both ways, in place of the boot keyboard on dabao (the controller has
//! endpoint slots for only four interfaces' worth of endpoints).
//!
//! Each report carries up to 63 bytes of the frame byte stream: byte 0 is the number of
//! valid bytes (1-63), the rest is data, zero padded. Frames (`bao_frames`) are
//! reassembled from the stream and checked by their CRC, so a lost report only costs that
//! frame.

use fugit::ExtU32;
use usb_device::bus::UsbBus;
use usb_device::class_prelude::UsbBusAllocator;
use xous_usb_hid::usb_class::prelude::*;

pub const REPORT_LEN: usize = 64;
pub const REPORT_DATA: usize = REPORT_LEN - 1;

/// Vendor usage page 0xFF42 ("B"), usage 1: Bao frames. 64-byte input and output reports,
/// no report IDs.
#[rustfmt::skip]
pub const BAO_REPORT_DESCRIPTOR: &[u8] = &[
    0x06, 0x42, 0xFF, // Usage Page (Vendor 0xFF42)
    0x09, 0x01,       // Usage (Bao frames)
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

pub struct RawBao<'a, B: UsbBus> {
    interface: Interface<'a, B, InBytes64, OutBytes64, ReportSingle>,
}

impl<'a, B: UsbBus> RawBao<'a, B> {
    pub fn write_report(&mut self, report: &[u8; REPORT_LEN]) -> usb_device::Result<()> {
        self.interface.write_report(report).map(|_| ())
    }

    pub fn read_report(&mut self, report: &mut [u8; REPORT_LEN]) -> usb_device::Result<usize> {
        self.interface.read_report(report)
    }
}

impl<'a, B: UsbBus> DeviceClass<'a> for RawBao<'a, B> {
    type I = Interface<'a, B, InBytes64, OutBytes64, ReportSingle>;

    fn interface(&mut self) -> &mut Self::I { &mut self.interface }

    fn reset(&mut self) {}

    fn tick(&mut self) -> Result<(), UsbHidError> { Ok(()) }
}

pub struct RawBaoConfig<'a> {
    interface: InterfaceConfig<'a, InBytes64, OutBytes64, ReportSingle>,
}

impl<'a> Default for RawBaoConfig<'a> {
    fn default() -> Self {
        let builder = InterfaceBuilder::new(BAO_REPORT_DESCRIPTOR)
            .expect("bao hid descriptor")
            .description("Bao frames")
            .in_endpoint(5.millis())
            .expect("bao hid in endpoint")
            .with_out_endpoint(5.millis())
            .expect("bao hid out endpoint");
        RawBaoConfig { interface: builder.build() }
    }
}

impl<'a, B: UsbBus + 'a> UsbAllocatable<'a, B> for RawBaoConfig<'a> {
    type Allocated = RawBao<'a, B>;

    fn allocate(self, usb_alloc: &'a UsbBusAllocator<B>) -> Self::Allocated {
        RawBao { interface: Interface::new(usb_alloc, self.interface) }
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
