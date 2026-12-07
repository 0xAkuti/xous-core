use crate::offsets::SlotIndex;

// no external SPI
pub const SPI_FLASH_LEN: usize = 0;
pub const SPI_FLASH_ID_MASK: u32 = 0xff_ff_ff;
pub const SPI_FLASH_IDS: [u32; 0] = [];

// no external RAM
pub const SWAP_RAM_LEN: usize = 0;
pub const SWAP_RAM_ID_MASK: u32 = 0xff_ff;
// KGD 5D, mfg ID 9D; remainder of bits are part of the EID
pub const SWAP_RAM_IDS: [u32; 0] = [];

// "Partition table" of external SPI FLASH
pub const SWAP_FLASH_ORIGIN: usize = 0x0000_0000;
pub const SWAP_FLASH_RESERVED_LEN: usize = 0;
pub const APP_FLASH_ORIGIN: usize = 0;
pub const APP_FLASH_RESERVED_LEN: usize = 0;

// No PDDB, because no FLASH
pub const PDDB_ORIGIN: usize = 0;
pub const PDDB_LEN: usize = 0;

// Location of on-chip application segment, as offset from RRAM start
pub const APP_RRAM_OFFSET: usize = 0x30_0000;
pub const APP_RRAM_START: usize = 0x6000_0000 + APP_RRAM_OFFSET - crate::signatures::SIGBLOCK_LEN;
pub const APP_RRAM_LEN: usize = 0xD_A000 + crate::signatures::SIGBLOCK_LEN;

/// Tiffin app store (Tiffin `docs/app-store.md`): apps the owner approved to stay across reboots,
/// in entries of whole pages after a directory page. At the end of the kernel region, below the
/// apps image; the kernel image must end before it (xtask checks), and the loader reserves it
/// for the keystore (PID 3).
pub const TIFFIN_STORE_LEN: usize = 0xB_D000;
pub const TIFFIN_STORE_START: usize = (APP_RRAM_START & !0xFFF) - TIFFIN_STORE_LEN;
const _: () = assert!(TIFFIN_STORE_START % 0x1000 == 0 && TIFFIN_STORE_START + TIFFIN_STORE_LEN <= APP_RRAM_START);
/// Most bytes the firmware apps image (`apps.img`, signature block included) may take (xtask
/// checks): the rest of the apps region is the app store's second range. The console alone is
/// about 305 KiB.
pub const APP_IMAGE_MAX: usize = 0x6_0000;
/// The app store's second range: the top of the apps region, above the firmware apps image. The
/// loader reserves it for the keystore (PID 3), like the first.
pub const TIFFIN_STORE2_START: usize = (APP_RRAM_START + APP_IMAGE_MAX + 0xFFF) & !0xFFF;
pub const TIFFIN_STORE2_LEN: usize = APP_RRAM_START + APP_RRAM_LEN - TIFFIN_STORE2_START;
const _: () = assert!((APP_RRAM_START + APP_RRAM_LEN) % 0x1000 == 0 && TIFFIN_STORE2_LEN >= 0x4_0000);
/// The store's ranges of RRAM, `(start, length)`, page-aligned; the first starts with the
/// directory. An entry never spans two ranges.
pub const TIFFIN_STORE_RANGES: [(usize, usize); 2] =
    [(TIFFIN_STORE_START, TIFFIN_STORE_LEN), (TIFFIN_STORE2_START, TIFFIN_STORE2_LEN)];

/// Tiffin app data (Tiffin `docs/app-data.md`): small sealed records apps keep on the device,
/// in 512-byte slots. Just below the app store; the kernel image must end before it (xtask
/// checks), and the loader reserves it for the keystore (PID 3).
pub const TIFFIN_DATA_LEN: usize = 0x1_0000;
pub const TIFFIN_DATA_START: usize = TIFFIN_STORE_START - TIFFIN_DATA_LEN;
const _: () = assert!(TIFFIN_DATA_START % 0x1000 == 0);

// Regulator voltage target at boot
pub const CPU_VDD_LDO_BOOT_MV: u32 = 810;
pub const DEFAULT_FCLK_FREQUENCY: u32 = 700_000_000;

/// All the slots of concern located in a single iterator. The idea is that everything is
/// condensed here and used to check for access integrity using the array below.
pub const DATA_SLOTS: [SlotIndex; 14] = [
    crate::offsets::SERIAL_NUMBER,
    crate::offsets::UUID,
    crate::offsets::IFR_HASH,
    crate::offsets::CP_ID,
    crate::offsets::BAO1_PUBKEY,
    crate::offsets::BAO2_PUBKEY,
    crate::offsets::BETA_PUBKEY,
    crate::offsets::DEV_PUBKEY,
    crate::offsets::BOOT1_PK_RECEIPT_SLOT0,
    crate::offsets::BOOT1_PK_RECEIPT_SLOT1,
    crate::offsets::BOOT1_PK_RECEIPT_SLOT2,
    crate::offsets::BOOT1_PK_RECEIPT_SLOT3,
    crate::offsets::COLLATERAL_SECRET,
    crate::offsets::COLLATERAL_PUBLIC,
];

pub use crate::baosec::ERASE_PROOF;
pub use crate::baosec::{
    CHAFF_KEYS, NUISANCE_KEYS, NUISANCE_KEYS_0, NUISANCE_KEYS_1, RMA_KEY, ROOT_SEED, THE_FLAG_1,
};

pub const KEY_SLOTS: [SlotIndex; 6] =
    [THE_FLAG_1, ROOT_SEED, RMA_KEY, NUISANCE_KEYS_0, NUISANCE_KEYS_1, CHAFF_KEYS];

// offsets into the application slot range for storing BIO config
pub const APP_BIO_CLK_INDEX: usize = 0;
pub const APP_BIO_PINS_INDEX: usize = 1;
pub const APP_BIO_CODE_VALID: usize = 2;
// total length is 0xf00 = 120 slots
pub const APP_BIO_CODE_INDICES: core::ops::Range<usize> = 3..123;

/// PID of usb-bao1x, which starts Tiffin's apps.
pub const USB_SERVICE_PID: u32 = 6;

/// Ticktimer opcode, from usb-bao1x only: blocking scalar, arg1 = the PID a new app got. The
/// ticktimer forgets the waits of the process that had the PID before. (Not in its `Opcode` enum,
/// which is the published `xous-api-ticktimer`'s.)
pub const TICKTIMER_FORGET_PID_OPCODE: usize = 0x100;
