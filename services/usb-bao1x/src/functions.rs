//! The dabao's USB functions as one `usb-device` class: the router (interface 0, carrying
//! Ledger's framing too when an app declares it), the HID interfaces apps declare, and the
//! smart card reader. One class with lists inside lets the interrupt handler poll a number of
//! interfaces it learns at boot without allocating. Control requests go to the interface they
//! name; endpoint events to every member, each checks its own endpoints.

use usb_device::class_prelude::*;
use usb_device::control;

use crate::ccid_class::Ccid;
use crate::tiffin_hid::RawTiffin;

pub struct Functions<'a, B: UsbBus> {
    pub router: RawTiffin<'a, B>,
    /// In the order of `Selection::hid`.
    pub hids: Vec<RawTiffin<'a, B>>,
    pub ccid: Option<Ccid<'a, B>>,
}

impl<'a, B: UsbBus> Functions<'a, B> {
    fn each(&mut self, mut f: impl FnMut(&mut dyn UsbClass<B>)) {
        f(&mut self.router);
        for h in self.hids.iter_mut() {
            f(h);
        }
        if let Some(c) = self.ccid.as_mut() {
            f(c);
        }
    }

    /// The member that has interface `iface`.
    fn owner(&mut self, iface: u16) -> Option<&mut dyn UsbClass<B>> {
        if iface == self.router.interface() as u16 {
            return Some(&mut self.router);
        }
        if let Some(h) = self.hids.iter_mut().find(|h| h.interface() as u16 == iface) {
            return Some(h);
        }
        match self.ccid.as_mut() {
            Some(c) if c.interface() as u16 == iface => Some(c),
            _ => None,
        }
    }
}

impl<B: UsbBus> UsbClass<B> for Functions<'_, B> {
    fn get_configuration_descriptors(&self, w: &mut DescriptorWriter) -> usb_device::Result<()> {
        self.router.get_configuration_descriptors(w)?;
        for h in &self.hids {
            h.get_configuration_descriptors(w)?;
        }
        if let Some(c) = &self.ccid {
            c.get_configuration_descriptors(w)?;
        }
        Ok(())
    }

    fn get_string(&self, index: StringIndex, lang_id: u16) -> Option<&str> {
        self.router
            .get_string(index, lang_id)
            .or_else(|| self.hids.iter().find_map(|h| h.get_string(index, lang_id)))
            .or_else(|| self.ccid.as_ref().and_then(|c| c.get_string(index, lang_id)))
    }

    fn reset(&mut self) { self.each(|c| c.reset()) }

    fn poll(&mut self) { self.each(|c| c.poll()) }

    fn control_out(&mut self, xfer: ControlOut<B>) {
        let req = *xfer.request();
        if req.recipient == control::Recipient::Interface {
            if let Some(c) = self.owner(req.index) {
                c.control_out(xfer);
            }
        }
    }

    fn control_in(&mut self, xfer: ControlIn<B>) {
        let req = *xfer.request();
        if req.recipient == control::Recipient::Interface {
            if let Some(c) = self.owner(req.index) {
                c.control_in(xfer);
            }
        }
    }

    fn endpoint_setup(&mut self, addr: EndpointAddress) { self.each(|c| c.endpoint_setup(addr)) }

    fn endpoint_out(&mut self, addr: EndpointAddress) { self.each(|c| c.endpoint_out(addr)) }

    fn endpoint_in_complete(&mut self, addr: EndpointAddress) { self.each(|c| c.endpoint_in_complete(addr)) }
}
