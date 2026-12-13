//! The smart card reader's USB interface (CCID class 0x0B): a bulk OUT and a bulk IN endpoint
//! on one endpoint number, no interrupt endpoint (the card is never removed, CCID 1.1 3.2.3).
//! Messages are at most `ccid::MAX_MESSAGE` bytes, so each is one packet. The driver has one IN
//! buffer per endpoint, so a message is handed over only once the last one went out.

use usb_device::class_prelude::*;
use usb_device::control;

/// Bulk packets at high speed.
const PACKET: u16 = 512;
const CCID_CLASS: u8 = 0x0B;
const DESC_CCID: u8 = 0x21;
/// Class request: abort the command with this sequence number (CCID 5.3.1).
const ABORT: u8 = 0x01;

pub struct Ccid<'a, B: UsbBus> {
    iface: InterfaceNumber,
    name: StringIndex,
    ep_out: EndpointOut<'a, B>,
    ep_in: EndpointIn<'a, B>,
    in_flight: bool,
}

impl<'a, B: UsbBus> Ccid<'a, B> {
    pub fn new(alloc: &'a UsbBusAllocator<B>) -> Self {
        Ccid {
            iface: alloc.interface(),
            name: alloc.string(),
            ep_out: alloc.bulk(PACKET),
            ep_in: alloc.bulk(PACKET),
            in_flight: false,
        }
    }

    /// Its interface number.
    pub fn interface(&self) -> u8 { self.iface.into() }

    /// The next packet from the computer.
    pub fn read(&mut self, buf: &mut [u8; PACKET as usize]) -> usb_device::Result<usize> { self.ep_out.read(buf) }

    /// Hands a message to the controller; `WouldBlock` while the last one is unsent.
    pub fn write(&mut self, message: &[u8]) -> usb_device::Result<()> {
        if self.in_flight {
            return Err(UsbError::WouldBlock);
        }
        self.ep_in.write(message)?;
        self.in_flight = true;
        Ok(())
    }
}

impl<B: UsbBus> UsbClass<B> for Ccid<'_, B> {
    fn get_configuration_descriptors(&self, w: &mut DescriptorWriter) -> usb_device::Result<()> {
        w.interface_alt(self.iface, usb_device::device::DEFAULT_ALTERNATE_SETTING, CCID_CLASS, 0, 0, Some(self.name))?;
        w.write(DESC_CCID, &crate::ccid::CLASS_DESCRIPTOR)?;
        w.endpoint(&self.ep_out)?;
        w.endpoint(&self.ep_in)
    }

    fn get_string(&self, index: StringIndex, _lang_id: u16) -> Option<&str> {
        (index == self.name).then_some("Tiffin smart card")
    }

    fn reset(&mut self) { self.in_flight = false; }

    fn control_out(&mut self, xfer: ControlOut<B>) {
        let req = *xfer.request();
        if req.recipient != control::Recipient::Interface
            || req.index != u8::from(self.iface) as u16
            || req.request_type != control::RequestType::Class
        {
            return;
        }
        // an abort needs no work: a command runs to its end, and the host waits for its reply
        if req.request == ABORT { xfer.accept().ok() } else { xfer.reject().ok() };
    }

    fn control_in(&mut self, xfer: ControlIn<B>) {
        let req = *xfer.request();
        if req.recipient == control::Recipient::Interface
            && req.index == u8::from(self.iface) as u16
            && req.request_type == control::RequestType::Class
        {
            // no clock frequencies or data rates to list (bNumClockSupported 0)
            xfer.reject().ok();
        }
    }

    fn endpoint_in_complete(&mut self, addr: EndpointAddress) {
        if addr == self.ep_in.address() {
            self.in_flight = false;
        }
    }
}
