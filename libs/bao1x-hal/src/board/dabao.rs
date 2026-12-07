// Constants that define pin locations, RAM offsets, etc. for the DaBao basic breakout board

use bao1x_api::*;

pub const DEFAULT_FCLK_FREQUENCY: u32 = bao1x_api::offsets::dabao::DEFAULT_FCLK_FREQUENCY;

// console uart buffer - needs to be fixed here because it matches dabao. Keeps the code base
// simple between the two variants for shared paths in the bootloader.
pub const UART_DMA_TX_BUF_PHYS: usize = utralib::HW_IFRAM0_MEM + utralib::HW_IFRAM0_MEM_LEN - 4096;

// RAM needs two buffers of 1k + 16 bytes = 2048 + 16 = 2064 bytes; round up to one page
pub const SPIM_RAM_IFRAM_ADDR: usize = utralib::HW_IFRAM0_MEM + utralib::HW_IFRAM0_MEM_LEN - 2 * 4096;

// app uart buffer
pub const APP_UART_IFRAM_ADDR: usize = utralib::HW_IFRAM0_MEM + utralib::HW_IFRAM0_MEM_LEN - 3 * 4096;

// one page for the I2C driver
pub const I2C_IFRAM_ADDR: usize = utralib::HW_IFRAM0_MEM + utralib::HW_IFRAM0_MEM_LEN - 4 * 4096;

// USB pages - USB subsystem is a hog, needs a lot of pages, note this is mutually exclusive with camera,
// can't use both at once
pub const CRG_IFRAM_PAGES: usize = 23; // +1 for extended application buffer by 4k
pub const CRG_UDC_MEMBASE: usize =
    utralib::HW_IFRAM1_MEM + utralib::HW_IFRAM1_MEM_LEN - CRG_IFRAM_PAGES * 0x1000;

// MANUALLY SYNCED TO ALLOCATIONS ABOVE
// inclusive numbering - we allocate pages from the top-down, so the last number should generally be 31
pub const IFRAM0_RESERVED_PAGE_RANGE: [usize; 2] = [31 - 4, 31];
pub const IFRAM1_RESERVED_PAGE_RANGE: [usize; 2] = [31 - 23, 31];

// Re-export all of the offsets exposed in the API
pub use bao1x_api::offsets::dabao::*;
pub use bao1x_api::offsets::*;

/// BIO pin of the touch pad apps' `user-presence` waits for (PB1; usb-bao1x `touch.rs`).
pub const PRESENCE_TOUCH_BIO_PIN: u8 = 1;
/// BIO pin of the refuse pad (PC1, across the board from PB1; usb-bao1x `presence.rs`).
pub const PRESENCE_REFUSE_BIO_PIN: u8 = 17;

const SE0_PIN: u8 = 13;
const SE0_PORT: IoxPort = IoxPort::PC;
/// Sets the SE0 pin to drive and returns the port number. Note this side-effects the boot switch reading.
pub fn setup_usb_pins<T: IoSetup + IoGpio>(iox: &T) -> (IoxPort, u8) {
    iox.setup_pin(
        SE0_PORT,
        SE0_PIN,
        Some(IoxDir::Output),
        Some(IoxFunction::Gpio),
        None,
        Some(IoxEnable::Enable), // enable the pullup - dabao switch happens by tri-state
        Some(IoxEnable::Enable),
        Some(IoxDriveStrength::Drive2mA),
    );
    (SE0_PORT, SE0_PIN)
}

/// Prep the boot switch for reading. Note this side-effects SE0.
pub fn setup_boot_pin<T: IoSetup + IoGpio>(iox: &T) -> (IoxPort, u8) {
    iox.setup_pin(
        SE0_PORT,
        SE0_PIN,
        Some(IoxDir::Input),
        Some(IoxFunction::Gpio),
        Some(IoxEnable::Enable), // enable the schmitt trigger on this pad
        Some(IoxEnable::Enable), // enable the pullup
        None,
        None,
    );
    (SE0_PORT, SE0_PIN)
}

pub fn setup_console_pins<T: IoSetup + IoGpio>(iox: &T) -> PeriphId {
    iox.setup_pin(
        IoxPort::PB,
        13,
        Some(IoxDir::Input),
        Some(IoxFunction::AF1),
        Some(IoxEnable::Enable),
        Some(IoxEnable::Enable),
        None,
        None,
    );
    iox.setup_pin(
        IoxPort::PB,
        14,
        Some(IoxDir::Output),
        Some(IoxFunction::AF1),
        None,
        None,
        Some(IoxEnable::Enable),
        Some(IoxDriveStrength::Drive4mA),
    );
    PeriphId::Uart2
}

pub fn setup_i2c_pins(iox: &dyn IoSetup) -> bao1x_api::I2cChannel {
    // I2C_SCL_B[0]
    iox.setup_pin(
        IoxPort::PB,
        11,
        Some(IoxDir::Output),
        Some(IoxFunction::AF1),
        None,
        None,
        Some(IoxEnable::Enable),
        Some(IoxDriveStrength::Drive2mA),
    );
    // I2C_SDA_B[0]
    iox.setup_pin(
        IoxPort::PB,
        12,
        Some(IoxDir::Output),
        Some(IoxFunction::AF1),
        Some(IoxEnable::Enable),
        None,
        Some(IoxEnable::Enable),
        Some(IoxDriveStrength::Drive2mA),
    );
    bao1x_api::I2cChannel::Channel0
}

// these are a bodge to allow some UDMA imports to work - they need to be present even if
// there currently no SPINOR devices attached.
pub const SPINOR_PAGE_LEN: u32 = 0x100;
pub const SPINOR_ERASE_SIZE: u32 = 0x1000; // this is the smallest sector size.
pub const SPINOR_BULK_ERASE_SIZE: u32 = 0x1_0000; // this is the bulk erase size.
pub const SPINOR_LEN: u32 = 16384 * 1024;

// sentinel used by test infrastructure to assist with parsing
// The format of any test infrastructure output to recover is as follows:
// _|TT|_<ident>,<data separated by commas>,_|TE|_
// where _|TT|_ and _|TE|_ are bookends around the data to be reported
// <ident> is a single-word identifier that routes the data to a given parser
// <data> is free-form data, which will be split at comma boundaries by the parser
pub const BOOKEND_START: &str = "_|TT|_";
pub const BOOKEND_END: &str = "_|TE|_";

// Process trust on dabao (Tiffin docs/app-identity.md, "Permissions").
//
// Services of the signed kernel image are trusted as part of that image. The loader starts them
// in the order `xtask` lists them (xous-ticktimer, keystore, xous-log, xous-names, usb-bao1x,
// bao1x-hal-service), so they get PIDs 2..=7; bao1x-hal-service checks its own PID at startup,
// so a change to the image fails loudly. Detached apps (PID 8 and up, dabao-console included)
// get privileges only from permission bits in their verified, developer-signed manifest, which
// services ask the keystore about (`AppPermissions`). The kernel writes the sender's PID into
// every message, and boot PIDs are never reassigned, so a PID names one process per boot.

/// PID of bao1x-hal-service, the last service in the kernel image.
pub const LAST_SERVICE_PID: u32 = 7;
/// PID of usb-bao1x, which runs the touch pads: the loader gives it their BIO FIFO pages
/// (`loader/src/reserve.rs` `USB_PID`); usb-bao1x checks it at startup.
pub use bao1x_api::dabao::USB_SERVICE_PID;

/// True for the kernel image's services.
pub fn is_service_pid(pid: Option<u32>) -> bool { matches!(pid, Some(p) if p >= 2 && p <= LAST_SERVICE_PID) }

/// Keystore server name and the `TiffinPermissionsOf` opcode (keystore-api `gen2_api.rs`; the
/// keystore asserts they match). Blocking scalar: arg1 = pid; reply arg1 = identity status
/// (1 = verified), arg2 = permission bits.
pub const KEYSTORE_SERVER_NAME: &str = "_Keystore server_";
pub const TIFFIN_PERMISSIONS_OF_OPCODE: usize = 8195;

/// Permission checks for servers, by sender PID. Services always pass; an app passes if its
/// verified manifest grants the permission. Answers for boot apps are cached for the boot
/// (their PIDs are never reused); runtime apps are asked every time.
#[cfg(feature = "std")]
pub struct AppPermissions {
    conn: Option<xous::CID>,
    cache: std::vec::Vec<(u32, u32)>,
}

#[cfg(feature = "std")]
impl AppPermissions {
    pub const fn new() -> Self { AppPermissions { conn: None, cache: std::vec::Vec::new() } }

    pub fn allows(&mut self, pid: Option<u32>, permission: u32) -> bool {
        let Some(pid) = pid else { return false };
        if is_service_pid(Some(pid)) {
            return true;
        }
        self.permissions_of(pid) & permission != 0
    }

    fn permissions_of(&mut self, pid: u32) -> u32 {
        if let Some((_, p)) = self.cache.iter().find(|(c, _)| *c == pid) {
            return *p;
        }
        let conn = match self.conn {
            Some(c) => c,
            None => {
                let xns = xous_api_names::XousNames::new().unwrap();
                match xns.request_connection_blocking(KEYSTORE_SERVER_NAME) {
                    Ok(c) => {
                        self.conn = Some(c);
                        c
                    }
                    Err(_) => return 0,
                }
            }
        };
        match xous::send_message(
            conn,
            xous::Message::new_blocking_scalar(TIFFIN_PERMISSIONS_OF_OPCODE, pid as usize, 0, 0, 0),
        ) {
            Ok(xous::Result::Scalar5(_, status, perms, runtime, _)) => {
                let perms = if status == 1 { perms as u32 } else { 0 };
                // a runtime app's PID can be reused by the next app the manager loads
                if runtime == 0 {
                    self.cache.push((pid, perms));
                }
                perms
            }
            // no answer: refuse now, but ask again next time
            _ => 0,
        }
    }
}
