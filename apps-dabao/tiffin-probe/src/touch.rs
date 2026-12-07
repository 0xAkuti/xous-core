//! Touch pads: can an unprivileged app reach what the touch sensors use?
//!
//! The approve pad (PB1) reports on BIO FIFO3, the refuse pad (PC1) on FIFO2; usb-bao1x starts
//! both sensors the first time something waits for a touch. Access checks only: the probe asks
//! the BIO service for those FIFOs and a core, maps the FIFO pages, and gives back whatever it
//! got at once. Nothing is written to the BIO.

use bao1x_api::bio::*;
use bao1x_api::bio_resources::*;
use bao1x_hal::bio::Bio;
use utralib::*;
use xous::{MemoryAddress, MemoryFlags};

use crate::{Report, say};

const FIFOS: [(&str, usize); 3] = [
    ("FIFO1", HW_BIO_FIFO1_BASE),
    ("FIFO2 (refuse pad)", HW_BIO_FIFO2_BASE),
    ("FIFO3 (approve pad)", HW_BIO_FIFO3_BASE),
];

fn spec(cores: Vec<CoreRequirement>, fifos: Vec<Fifo>) -> ResourceSpec {
    ResourceSpec { claimer: "tiffin-probe".to_string(), cores, fifos, static_pins: vec![], dynamic_pin_count: 0 }
}

pub fn run(r: &mut Report) {
    say!(r, "== touch: what the touch pads use (PB1 on FIFO3, PC1 on FIFO2) ==");
    let bio = Bio::new();
    match bio.resource_availability() {
        Ok(a) => {
            say!(r, "  BIO cores now: {:?}", a.cores);
            say!(r, "  BIO FIFOs now: {:?}", a.fifos);
        }
        Err(e) => say!(r, "  BIO resource list: {:?}", e),
    }
    for (name, addr) in FIFOS {
        let what = match xous::map_memory(MemoryAddress::new(addr), None, 4096, MemoryFlags::R | MemoryFlags::W) {
            Ok(m) => {
                xous::unmap_memory(m).ok();
                "MAPPED".to_string()
            }
            Err(e) => format!("refused: {:?}", e),
        };
        say!(r, "  map {} page {:08x}: {}", name, addr, what);
    }
    for (what, s) in [
        ("FIFO2 (refuse pad)", spec(vec![], vec![Fifo::Fifo2])),
        ("FIFO3 (approve pad)", spec(vec![], vec![Fifo::Fifo3])),
        ("a BIO core", spec(vec![CoreRequirement::Any], vec![])),
    ] {
        match bio.claim_resources(&s) {
            Ok(g) => {
                let back = bio.release_resources(g.grant_id);
                say!(r, "  BIO service: claim {}: GRANTED {:?} (given back: {:?})", what, g.cores, back);
            }
            Err(e) => say!(r, "  BIO service: claim {}: refused ({:?})", what, e),
        }
    }
}

/// Asks the BIO service to stop the approve pad's sensor core (found by its claimer,
/// "Captouch"), which this app doesn't hold. If the service does it, touches of PB1 stop
/// counting until the Dabao restarts: run only to show whether the service checks who asks.
pub fn stop(r: &mut Report) {
    say!(r, "== touch-stop: stop the approve pad's sensor core (not this app's) ==");
    let mut bio = Bio::new();
    let cores = match bio.resource_availability() {
        Ok(a) => a.cores,
        Err(e) => {
            say!(r, "  BIO resource list: {:?}", e);
            return;
        }
    };
    let Some(i) = cores.iter().position(|c| c.as_deref() == Some("Captouch")) else {
        say!(r, "  the approve pad's sensor isn't running yet (nothing has waited for a touch)");
        return;
    };
    let core = BioCore::from(i);
    // the reply carries no result either way: whether touches still count is the test
    let sent = bio.de_init_core(core);
    say!(r, "  asked the BIO service to stop {:?} (claimed by Captouch): sent {:?}", core, sent);
    say!(r, "  now touch PB1 during a touch wait: if it no longer counts, the service didn't check");
}
