pub const SERVER_NAME_KEYS: &str = "_Keystore server_";

/// Size of a checksummed block in pages. 0x100 = 256 pages,
/// or 1 MiB for a checksummed block. This is specified in 4kiB pages
/// because it really doesn't make sense to checksum anything smaller
/// than that, and it allows us to grow the size of a single checksummed
/// block to well over 4GiB.
pub const CHECKSUM_BLOCKLEN_PAGE: u32 = 0x100;
/// TODO: set PDDB length based on board-specific config params
pub const TOTAL_CHECKSUMS: u32 = 4096 * 1024 / (CHECKSUM_BLOCKLEN_PAGE * 4096);

#[derive(num_derive::FromPrimitive, num_derive::ToPrimitive, Debug)]
pub enum Opcode {
    /// initiate an AES oracle operation
    AesOracle = 4,
    /// initiate key wrapper operation
    AesKwp = 5,
    /// Ephemeral secret operations. Split into MSB/LSB pairs, because we want to strictly use
    /// scalar messages only for this. This helps to ensure to leakage of secrets to memory pages
    /// (there is some risk of stack spillage, but this at least reduces the attack surface).
    /// The ephemeral secret is 192 bits long - so the `Scalar` operation is split into 1x control
    /// word, and 3x 32 bit words that transmit the secret.
    Ephemeral = 256,
    /// Flag operations
    GetFlags = 512,
    SetFlags = 513,
    /// One way counter operations
    GetOneWayCounter = 768,
    IncOneWayCounter = 769,

    /// Application key operations
    #[cfg(feature = "app-keys")]
    AppKeyOp = 1024,

    /// Call to trigger that swap is encrypted
    #[cfg(feature = "swap")]
    EnsureSwapEncryption = 1536,

    // ----- below are non-cryptographic opcodes but used to manipulate sensitive state -----
    /// Set bootwait parameters
    Bootwait = 4096,
    IsDeveloper = 4097,

    // ----- Tiffin key service (Tiffin docs/app-identity.md). Open to apps; answers per caller -----
    /// The caller's app identity as the loader verified it. Lent-mutable page, layout in
    /// `tiffin::Identity`.
    TiffinWhoAmI = 8192,
    /// X25519 public key of the caller's key for a purpose. Lent-mutable page, `tiffin::KeyOp`.
    TiffinX25519Public = 8193,
    /// X25519 agreement between the caller's key for a purpose and a peer public key; returns
    /// the shared secret, never the private key. Lent-mutable page, `tiffin::KeyOp`.
    TiffinX25519Agree = 8194,
    /// The verified permissions of a PID (public). Blocking scalar: arg1 = pid; reply
    /// arg1 = identity status, arg2 = permission bits, arg3 = 1 if the app was loaded at
    /// runtime (don't cache: its PID can be reused). (Duplicated in bao1x-hal `board/dabao.rs`.)
    TiffinPermissionsOf = 8195,
    /// Every detached app's identity (public). Lent-mutable page, `tiffin::write_app_table`.
    TiffinListApps = 8196,
    /// Encrypt a secret of the caller's under its identity and a purpose. Lent-mutable page,
    /// `tiffin::SealOp`; needs `keys`.
    TiffinSeal = 8197,
    /// Decrypt a blob from `TiffinSeal`; only the same identity and purpose can. `tiffin::SealOp`.
    TiffinUnseal = 8198,
    /// Services only (the app manager): give a process started at runtime the identity in a
    /// developer-signed manifest. Lent-mutable page, `tiffin::RegisterOp`.
    TiffinRegisterApp = 8199,
    /// Services only: forget a runtime process's identity. Blocking scalar: arg1 = pid;
    /// reply arg1 = 0 (removed) or 1 (no such runtime app).
    TiffinUnregisterApp = 8200,
    /// Services only: the Tiffin app store (docs/app-store.md). Lent-mutable page, sub-op in byte 4
    /// (`tiffin::store_op`).
    TiffinStore = 8201,
    /// P-256 public key of the caller's key for a purpose and input. Lent-mutable page,
    /// `tiffin::P256Op`; needs `keys`.
    TiffinP256Public = 8202,
    /// ECDSA P-256 signature (r || s, RFC 6979 nonces) of a SHA-256 digest with that key; the
    /// private key never leaves the key service. `tiffin::P256Op`; needs `keys`.
    TiffinP256Sign = 8203,
    /// 32 bytes from the TRNG, for verified apps. Lent-mutable page, `tiffin::RandomOp`.
    TiffinRandom = 8204,
    /// The caller's records on the device (`tiffin_data`): read, write, delete, list, room.
    /// Lent-mutable page (`tiffin_data::data_op`); needs a verified identity with `storage`.
    TiffinData = 8205,
    /// A key of the device's seed at a wallet path its manifest names or below it
    /// (`tiffin_manifest::WalletPath`), used inside the key service: its public key, a signature,
    /// or a shared secret. Lent-mutable page, `tiffin::WalletOp`. (8206 handed out the node
    /// itself, until 2026.12.12.4.)
    TiffinWallet = 8207,

    /// Used to map unknown opcodes
    InvalidCall = 65535,
}

#[derive(num_derive::FromPrimitive, num_derive::ToPrimitive, Debug)]
pub enum EphemeralOp {
    GetLsb,
    SetLsb,
    GetMsb,
    SetMsb,
}

/// Series of magic numbers not meant for cryptographic authentication,
/// but for detecting fat-fingered API implementations.
pub const OWC_MAGIC_GET: [usize; 3] = [0x2b46_2ab3, 0xf7e3_1b59, 0x7bba_d222];
pub const OWC_MAGIC_INC: [usize; 3] = [0xeb5d_fc81, 0x8b6d_6a90, 0xf720_491a];
pub const APPKEY_GUARD: [u32; 4] = [0x3936_e7a6, 0xfc53_a1f7, 0xf2eb_16f3, 0xd2cc_22d9];
