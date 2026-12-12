use bao1x_api::{APP_OWC_BEGIN, BackupFlags, OneWayErr};
use bao1x_hal::acram::MAX_ONEWAY_COUNTERS;
use bao1x_hal::board::{BOOKEND_END, BOOKEND_START};
use bao1x_hal::rram::Reram;
use keystore_api::*;
use num_traits::*;
use xous::SID;
use xous_ipc::Buffer;

use crate::platform::KeyStore;

pub fn keystore(sid: SID) -> ! {
    let hal = bao1x_hal_service::Hal::new();
    let mut rram = Reram::new();
    let mut store = KeyStore::init_mappings(&mut rram);
    let mut backup_mgr = bao1x_hal::buram::BackupManager::new();
    // does nothing if the keys are already initialized
    store.ensure_system_init(&mut rram);
    // derive the master key
    store.derive_master_key();

    if store.is_collateral_erased() {
        log::info!("{}COLLATERAL.ERASED,{}", BOOKEND_START, BOOKEND_END);
    } else {
        log::error!("Collateral is not erased - protocol error for Baochip firmwares!");
        log::info!("{}COLLATERAL.FAIL,{}", BOOKEND_START, BOOKEND_END);
    }

    #[cfg(feature = "swap")]
    let xns = xous_names::XousNames::new().unwrap();

    // App identities (Tiffin docs/app-identity.md): the loader's PID/code-hash table, checked
    // here against the developers' signed manifests.
    #[cfg(feature = "board-dabao")]
    assert_eq!(SERVER_NAME_KEYS, bao1x_hal::board::KEYSTORE_SERVER_NAME);
    #[cfg(feature = "board-dabao")]
    let mut tiffin_apps = super::tiffin::load_identities();
    // PIDs the app manager registered at runtime (docs/hot-install.md)
    #[cfg(feature = "board-dabao")]
    let mut tiffin_runtime: Vec<u8> = Vec::new();
    // apps the owner approved to start at boot (docs/app-store.md)
    #[cfg(feature = "board-dabao")]
    let mut app_store = super::appstore::AppStore::new(&mut rram);
    // small records apps keep on the device (docs/app-data.md)
    #[cfg(feature = "board-dabao")]
    let mut app_data = super::appdata::AppData::new(&mut rram);
    #[cfg(feature = "board-dabao")]
    let mut tiffin_keys = super::tiffin::KeyService::new(store.tiffin_seed(), store.is_developer());
    // device setup: the master from recovery words, or a reset (docs/recovery.md)
    #[cfg(feature = "board-dabao")]
    let mut setup = super::setup::Setup::new();
    #[cfg(feature = "board-dabao")]
    let mut backup = super::backup::Backup::new();
    #[cfg(feature = "board-dabao")]
    for (pid, id) in tiffin_apps.iter() {
        log::info!("app PID {}: {} v{} status {}", pid, id.app_id(), id.app_version, id.status);
    }

    let mut msg_opt = None;

    // allow preemption once the keystore has claimed locks on all its critical resources
    // On Dabao the HAL server may be waiting on this keystore for an app's permissions
    // (AppPermissions), so a blocking call here would deadlock.
    #[cfg(feature = "board-dabao")]
    hal.set_preemption_nowait(true);
    #[cfg(not(feature = "board-dabao"))]
    hal.set_preemption(true);
    loop {
        xous::reply_and_receive_next(sid, &mut msg_opt).unwrap();
        let msg = msg_opt.as_mut().unwrap();
        let opcode = num_traits::FromPrimitive::from_usize(msg.body.id()).unwrap_or(Opcode::InvalidCall);
        log::debug!("{:?}", opcode);
        #[cfg(feature = "board-dabao")]
        if !caller_allowed(msg.sender.pid(), &opcode, &tiffin_apps) {
            log::warn!("refused {:?} from PID {:?}", opcode, msg.sender.pid());
            #[cfg(feature = "app-keys")]
            if let (Opcode::AppKeyOp, Some(mem)) = (&opcode, msg.body.memory_message_mut()) {
                let mut buffer = unsafe { Buffer::from_memory_message_mut(mem) };
                buffer.replace(AppKey::AccessDenied).ok();
            }
            // the reply at the top of the loop hands the message back unprocessed
            continue;
        }
        match opcode {
            Opcode::AesOracle => {
                if let Some(mem) = msg.body.memory_message_mut() {
                    let mut buffer = unsafe { Buffer::from_memory_message_mut(mem) };
                    // as_flat saves a copy step, but we have to deserialize some enums manually
                    let mut aes_op = buffer.to_original::<AesOp, _>().unwrap();
                    // TODO: add hardening checks to the deserialization of AesOp. Can't assume the
                    // values are correct coming into this server.
                    store.aes_op(&mut aes_op).expect("couldn't perform AES op");
                    buffer.replace(aes_op).unwrap();
                }
            }
            Opcode::AesKwp => {
                if let Some(mem) = msg.body.memory_message_mut() {
                    let mut buffer = unsafe { Buffer::from_memory_message_mut(mem) };
                    let mut kwp = buffer.to_original::<KeyWrapper, _>().unwrap();
                    // TODO: add hardening checks to the deserialization of AesOp. Can't assume the
                    // values are correct coming into this server.
                    store.aes_kwp(&mut kwp).expect("couldn't wrap key");
                    buffer.replace(kwp).unwrap();
                }
            }
            Opcode::Ephemeral => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    let ephemeral_op: EphemeralOp =
                        num_traits::FromPrimitive::from_usize(scalar.arg1).expect("invalid ephemeral op");
                    let offset = match ephemeral_op {
                        EphemeralOp::GetLsb | EphemeralOp::SetLsb => 0,
                        EphemeralOp::GetMsb | EphemeralOp::SetMsb => bao1x_hal::buram::KEY_LEN / 2,
                    };
                    match ephemeral_op {
                        EphemeralOp::SetLsb | EphemeralOp::SetMsb => {
                            let mut key = backup_mgr.get_backup_key();
                            key[offset..offset + 4].copy_from_slice(&scalar.arg2.to_le_bytes());
                            key[offset + 4..offset + 8].copy_from_slice(&scalar.arg3.to_le_bytes());
                            key[offset + 8..offset + 12].copy_from_slice(&scalar.arg4.to_le_bytes());
                            // zeroize
                            scalar.arg1 = 0;
                            scalar.arg2 = 0;
                            scalar.arg3 = 0;
                            scalar.arg4 = 0;
                            backup_mgr.set_backup_key(key);
                        }
                        EphemeralOp::GetLsb | EphemeralOp::GetMsb => {
                            let key = backup_mgr.get_backup_key();
                            scalar.arg2 =
                                u32::from_le_bytes(key[offset..offset + 4].try_into().unwrap()) as usize;
                            scalar.arg3 =
                                u32::from_le_bytes(key[offset + 4..offset + 8].try_into().unwrap()) as usize;
                            scalar.arg4 =
                                u32::from_le_bytes(key[offset + 8..offset + 12].try_into().unwrap()) as usize;
                        }
                    }
                }
            }
            Opcode::GetFlags => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    let flags = backup_mgr.get_flags();
                    scalar.arg1 = flags.raw_value() as usize;
                }
            }
            Opcode::SetFlags => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    let flag = BackupFlags::new_with_raw_value(scalar.arg1 as u32);
                    backup_mgr.set_flags(flag);
                }
            }
            Opcode::Bootwait => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    let is_some = scalar.arg1 != 0;
                    let enable = scalar.arg2 != 0;
                    match store.set_bootwait(if is_some { Some(enable) } else { None }) {
                        Ok(last) => {
                            if last {
                                scalar.arg1 = 1;
                            } else {
                                scalar.arg1 = 0;
                            }
                        }
                        _ => panic!("Couldn't set bootwait"),
                    }
                }
            }
            Opcode::IsDeveloper => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    if store.is_developer() { scalar.arg1 = 0 } else { scalar.arg1 = 1 }
                }
            }
            Opcode::IncOneWayCounter => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    if [scalar.arg2, scalar.arg3, scalar.arg4] == OWC_MAGIC_INC
                        && scalar.arg1 < MAX_ONEWAY_COUNTERS
                    {
                        if !cfg!(feature = "owc-inc") && scalar.arg1 < APP_OWC_BEGIN {
                            scalar.arg1 = OneWayErr::OutOfBounds.to_usize().unwrap();
                        } else {
                            match unsafe { store.owc.inc(scalar.arg1) } {
                                Ok(_) => {
                                    scalar.arg1 = OneWayErr::None.to_usize().unwrap();
                                }
                                Err(e) => scalar.arg1 = e.to_usize().unwrap(),
                            }
                        }
                    } else {
                        scalar.arg1 = OneWayErr::InternalError.to_usize().unwrap();
                    }
                }
            }
            Opcode::GetOneWayCounter => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    if [scalar.arg2, scalar.arg3, scalar.arg4] == OWC_MAGIC_GET
                        && scalar.arg1 < MAX_ONEWAY_COUNTERS
                    {
                        match store.owc.get(scalar.arg1) {
                            Ok(val) => {
                                scalar.arg1 = OneWayErr::None.to_usize().unwrap();
                                scalar.arg2 = val as usize;
                            }
                            Err(e) => scalar.arg1 = e.to_usize().unwrap(),
                        }
                    } else {
                        scalar.arg1 = OneWayErr::InternalError.to_usize().unwrap();
                    }
                }
            }
            #[cfg(feature = "app-keys")]
            Opcode::AppKeyOp => {
                if let Some(mem) = msg.body.memory_message_mut() {
                    let mut buffer = unsafe { Buffer::from_memory_message_mut(mem) };
                    // as_flat saves a copy step, but we have to deserialize some enums manually
                    let mut app_key = buffer.to_original::<AppKey, _>().unwrap();
                    match app_key {
                        AppKey::ReadRequest { guard, index } => {
                            if guard != APPKEY_GUARD {
                                app_key = AppKey::InternalError;
                            } else {
                                match store.read_app_key(index) {
                                    Ok(d) => app_key = AppKey::ReadResponse { data: d },
                                    Err(xous::Error::AccessDenied) => app_key = AppKey::AccessDenied,
                                    _ => app_key = AppKey::InternalError,
                                }
                            }
                        }
                        AppKey::Write { guard, index, data } => {
                            if guard != APPKEY_GUARD {
                                app_key = AppKey::InternalError
                            } else {
                                match store.write_app_key(&mut rram, index, data) {
                                    Ok(_) => app_key = AppKey::Success,
                                    Err(xous::Error::AccessDenied) => app_key = AppKey::AccessDenied,
                                    Err(xous::Error::HardwareError) => app_key = AppKey::WriteError,
                                    _ => app_key = AppKey::InternalError,
                                }
                            }
                        }
                        _ => app_key = AppKey::InternalError,
                    }
                    buffer.replace(app_key).unwrap();
                }
            }
            #[cfg(feature = "swap")]
            Opcode::EnsureSwapEncryption => {
                if let Some(mem) = msg.body.memory_message() {
                    let buffer = unsafe { Buffer::from_memory_message(mem) };
                    let swap_call = buffer.to_original::<SwapEncryptCall, _>().unwrap();
                    if let Ok(cid) = xns.request_connection_blocking(&swap_call.status_server) {
                        #[cfg(feature = "legacy-swap-key")]
                        let key = store.get_swap_key(&mut rram);
                        #[cfg(not(feature = "legacy-swap-key"))]
                        let key = store.get_swap_key();
                        if !store.is_developer() {
                            let _ = store
                                .ensure_swap_encryption(cid, swap_call.status_opcode, swap_call.token, key)
                                .inspect_err(|e| log::info!("Couldn't ensure swap encryption: {:?}", e));
                        }
                        // set completion to 100%
                        xous::try_send_message(
                            cid,
                            xous::Message::new_scalar(
                                swap_call.status_opcode as usize,
                                100,
                                swap_call.token[0] as usize,
                                swap_call.token[1] as usize,
                                swap_call.token[2] as usize,
                            ),
                        )
                        .ok();
                        log::info!("{}SWAP.ENCRYPTED,{}", BOOKEND_START, BOOKEND_END);
                    } else {
                        log::warn!(
                            "Swap encryption check skipped because the caller provided an invalid server name for status feedback"
                        );
                    }
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::TiffinWhoAmI => {
                let sender = msg.sender.pid().map(|p| p.get());
                if let Some(mem) = msg.body.memory_message_mut() {
                    let page: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
                    if page.len() >= keystore_api::tiffin::IDENTITY_LEN {
                        let unknown = keystore_api::tiffin::Identity::unknown();
                        let id = tiffin_apps
                            .iter()
                            .find(|(pid, _)| Some(*pid) == sender)
                            .map(|(_, id)| id)
                            .unwrap_or(&unknown);
                        id.write(page);
                        if page.len() > keystore_api::tiffin::WHOAMI_ORIGIN {
                            page[keystore_api::tiffin::WHOAMI_ORIGIN] = store.tiffin_origin();
                        }
                    }
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::TiffinX25519Public | Opcode::TiffinX25519Agree => {
                let agree = matches!(opcode, Opcode::TiffinX25519Agree);
                let sender = msg.sender.pid().map(|p| p.get());
                let caller = tiffin_apps.iter().find(|(pid, _)| Some(*pid) == sender).map(|(_, id)| id);
                if let Some(mem) = msg.body.memory_message_mut() {
                    let page: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
                    if page.len() >= keystore_api::tiffin::KeyOp::LEN {
                        tiffin_keys.x25519(caller, page, agree);
                    }
                }
            }
            // services only (caller_allowed): the app manager in usb-bao1x
            #[cfg(feature = "board-dabao")]
            Opcode::TiffinRegisterApp => {
                if let Some(mem) = msg.body.memory_message_mut() {
                    let page: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
                    if page.len() >= keystore_api::tiffin::RegisterOp::LEN {
                        let stored = app_store.as_ref().map(|s| s.manifests()).unwrap_or_default();
                        super::tiffin::register(&mut tiffin_apps, &mut tiffin_runtime, &stored, page);
                    }
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::TiffinStore => {
                use keystore_api::tiffin::store_op;
                if let (Some(mem), Some(app_store)) = (msg.body.memory_message_mut(), app_store.as_mut()) {
                    let page: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
                    if page.len() >= 4096 && (store_op::SETUP_STATUS..=store_op::RESET).contains(&page[4]) {
                        let owners = store.tiffin_owners();
                        let current = store.tiffin_origin();
                        let mut random = |b: &mut [u8]| {
                            let xns = xous_names::XousNames::new().unwrap();
                            let mut trng = bao1x_hal_service::trng::Trng::new(&xns).unwrap();
                            rand::RngCore::fill_bytes(&mut trng, b);
                        };
                        let mut write = |new: Option<(&[u8; 64], u8)>| match new {
                            Some(_) => store.set_tiffin_seed(&mut rram, new),
                            // the seed first: without it the old records can't be opened
                            None => {
                                let erased = store.set_tiffin_seed(&mut rram, None);
                                let wiped = app_data.as_mut().map_or(true, |d| d.wipe(&mut rram));
                                erased && wiped
                            }
                        };
                        let stored = || store.tiffin_seed();
                        if setup.handle(page, current, &owners, &mut random, &stored, &mut write) {
                            tiffin_keys = super::tiffin::KeyService::new(store.tiffin_seed(), store.is_developer());
                        }
                    } else if page.len() >= 4096 && (store_op::BACKUP_BEGIN..=store_op::RESTORE_COMMIT).contains(&page[4]) {
                        let owners = store.tiffin_owners();
                        let mut random = |b: &mut [u8]| {
                            let xns = xous_names::XousNames::new().unwrap();
                            let mut trng = bao1x_hal_service::trng::Trng::new(&xns).unwrap();
                            rand::RngCore::fill_bytes(&mut trng, b);
                        };
                        match app_data.as_mut() {
                            Some(d) => backup.handle(
                                page,
                                &tiffin_keys,
                                &owners,
                                || setup.take_challenge(),
                                d,
                                &mut rram,
                                &mut random,
                            ),
                            None => keystore_api::tiffin::store_answer(page, keystore_api::tiffin::StoreResult::NoAnswer),
                        }
                    } else if page.len() >= 4096 && page[4] == store_op::START {
                        // a stored app the manager started: check it, register it, map its code
                        use keystore_api::tiffin::{StoreResult, store_answer};
                        let stored = app_store.manifests();
                        let r = match app_store.start_check(page) {
                            Err(r) => r,
                            Ok(start) => match super::tiffin::register_app(
                                &mut tiffin_apps,
                                &mut tiffin_runtime,
                                &stored,
                                start.pid,
                                &start.code_hash,
                                &start.manifest,
                            ) {
                                Err(keystore_api::tiffin::RegisterResult::WalletTaken) => StoreResult::WalletTaken,
                                Err(_) => StoreResult::Refused,
                                Ok(id) => match app_store.start_map(&start) {
                                    Ok(_) => {
                                        id.write(&mut page[16..]);
                                        StoreResult::Ok
                                    }
                                    Err(r) => {
                                        super::tiffin::unregister(&mut tiffin_apps, &mut tiffin_runtime, start.pid);
                                        r
                                    }
                                },
                            },
                        };
                        store_answer(page, r);
                    } else if page.len() >= 4096 && page[4] == store_op::WIPE_DATA {
                        // an uninstalled app's data (owner-signed); never while it runs
                        use keystore_api::tiffin::{OWNER_OP_WIPE_DATA, StoreResult, store_answer};
                        use sha2::Digest;
                        let owners = store.tiffin_owners();
                        let ident: [u8; 32] = page[8..40].try_into().unwrap();
                        let hash: [u8; 64] = sha2::Sha512::digest(ident).into();
                        let r = match app_store.check_owner(&owners, OWNER_OP_WIPE_DATA, &hash, &page[40..104]) {
                            Err(r) => r,
                            Ok(()) if tiffin_apps.iter().any(|(_, id)| id.identity == ident) => StoreResult::Refused,
                            Ok(()) => match app_data.as_mut().map(|d| d.wipe_owner(&mut rram, &ident)) {
                                Some(Some(n)) => {
                                    log::info!("app data: wiped {} slots of an app", n);
                                    StoreResult::Ok
                                }
                                Some(None) => StoreResult::WriteError,
                                None => StoreResult::NoAnswer,
                            },
                        };
                        store_answer(page, r);
                    } else if page.len() >= 4096 && page[4] == store_op::BOOT {
                        // boot1's wait: owner-signed (the app manager saw a hold); only this counter
                        use bao1x_api::BootWaitCoding;
                        use keystore_api::tiffin::{BOOT_DOMAIN, OWNER_OP_BOOT, StoreResult, store_answer};
                        use sha2::Digest;
                        let mode = page[8];
                        let waits = |s: &KeyStore| {
                            s.owc.get_decoded::<BootWaitCoding>().map(|w| w == BootWaitCoding::Enable)
                        };
                        let r = match mode {
                            store_op::BOOT_CHECK => Ok(()),
                            store_op::BOOT_NO_WAIT | store_op::BOOT_WAIT | store_op::BOOT_RESTART => {
                                let owners = store.tiffin_owners();
                                let hash: [u8; 64] = sha2::Sha512::digest([BOOT_DOMAIN, &[mode]].concat()).into();
                                app_store.check_owner(&owners, OWNER_OP_BOOT, &hash, &page[12..76]).and_then(|()| {
                                    let want = mode != store_op::BOOT_NO_WAIT;
                                    // a toggle flips it: at most one step (two if a read went wrong)
                                    for _ in 0..2 {
                                        match waits(&store) {
                                            Ok(w) if w == want => return Ok(()),
                                            Ok(_) => {
                                                if store.owc.inc_coded::<BootWaitCoding>().is_err() {
                                                    return Err(StoreResult::WriteError);
                                                }
                                            }
                                            Err(_) => return Err(StoreResult::WriteError),
                                        }
                                    }
                                    if waits(&store) == Ok(want) { Ok(()) } else { Err(StoreResult::WriteError) }
                                })
                            }
                            _ => Err(StoreResult::BadInput),
                        };
                        match (r, waits(&store)) {
                            (Ok(()), Ok(w)) => {
                                if mode != store_op::BOOT_CHECK {
                                    log::info!("boot: boot1 {} now", if w { "waits" } else { "boots straight on" });
                                }
                                page[8] = w as u8;
                                store_answer(page, StoreResult::Ok);
                            }
                            (Err(e), _) => store_answer(page, e),
                            (Ok(()), Err(_)) => store_answer(page, StoreResult::WriteError),
                        }
                    } else if page.len() >= 4096 && page[4] == store_op::LOG {
                        // reading the diagnostics log: owner-signed; the app manager holds the log
                        use keystore_api::tiffin::{LOG_DOMAIN, OWNER_OP_LOG, store_answer};
                        use sha2::Digest;
                        let owners = store.tiffin_owners();
                        let hash: [u8; 64] = sha2::Sha512::digest([LOG_DOMAIN, &page[8..12]].concat()).into();
                        let r = app_store.check_owner(&owners, OWNER_OP_LOG, &hash, &page[12..76]);
                        store_answer(page, r.err().unwrap_or(keystore_api::tiffin::StoreResult::Ok));
                    } else if page.len() >= 4096 && page[4] == store_op::USAGE {
                        use keystore_api::tiffin::{StoreResult, store_answer};
                        let (have, used, apps) = app_store.usage();
                        page[8..12].copy_from_slice(&(have as u32).to_le_bytes());
                        page[12..16].copy_from_slice(&(used as u32).to_le_bytes());
                        let (slots, data) = app_data.as_ref().map_or((0, Vec::new()), |d| d.usage());
                        page[16..20].copy_from_slice(&(slots as u32).to_le_bytes());
                        let in_use: usize = data.iter().map(|(_, n)| n).sum();
                        page[20..24].copy_from_slice(&(in_use as u32).to_le_bytes());
                        page[24..28].copy_from_slice(&(keystore_api::tiffin_data::DATA_SLOT_LEN as u32).to_le_bytes());
                        page[28] = apps.len() as u8;
                        for (k, (id, bytes)) in apps.iter().enumerate() {
                            let at = 32 + k * store_op::USAGE_APP;
                            page[at..at + 32].copy_from_slice(id);
                            page[at + 32..at + 36].copy_from_slice(&(*bytes as u32).to_le_bytes());
                        }
                        let fit = (4096 - store_op::USAGE_DATA_AT) / store_op::USAGE_DATA;
                        page[29] = data.len().min(fit) as u8;
                        for (k, (id, n)) in data.iter().take(fit).enumerate() {
                            let at = store_op::USAGE_DATA_AT + k * store_op::USAGE_DATA;
                            page[at..at + 32].copy_from_slice(id);
                            page[at + 32..at + 36].copy_from_slice(&(*n as u32).to_le_bytes());
                        }
                        store_answer(page, StoreResult::Ok);
                    } else if page.len() >= 4096 {
                        let owners = store.tiffin_owners();
                        let names = store.tiffin_owner_names();
                        app_store.handle(page, &mut rram, &owners, &tiffin_apps, &names, |rram, i, k, name| {
                            // the key last when pairing (an unnamed key is still paired), first when unpairing
                            match k {
                                Some(k) => store.set_tiffin_owner_name(rram, i, name) && store.set_tiffin_owner(rram, i, Some(k)),
                                None => store.set_tiffin_owner(rram, i, None) && store.set_tiffin_owner_name(rram, i, name),
                            }
                        });
                    }
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::TiffinUnregisterApp => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    let pid = scalar.arg1;
                    let removed = pid <= u8::MAX as usize
                        && super::tiffin::unregister(&mut tiffin_apps, &mut tiffin_runtime, pid as u8);
                    // its code no longer runs from the store
                    if let (true, Some(app_store)) = (pid <= u8::MAX as usize, app_store.as_mut()) {
                        app_store.unpin(pid as u8);
                    }
                    scalar.arg1 = if removed { 0 } else { 1 };
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::TiffinSeal | Opcode::TiffinUnseal => {
                let unseal = matches!(opcode, Opcode::TiffinUnseal);
                let sender = msg.sender.pid().map(|p| p.get());
                let caller = tiffin_apps.iter().find(|(pid, _)| Some(*pid) == sender).map(|(_, id)| id);
                if let Some(mem) = msg.body.memory_message_mut() {
                    let page: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
                    if page.len() >= keystore_api::tiffin::SealOp::LEN {
                        tiffin_keys.seal(caller, page, unseal, |n| {
                            let xns = xous_names::XousNames::new().unwrap();
                            let mut trng = bao1x_hal_service::trng::Trng::new(&xns).unwrap();
                            rand::RngCore::fill_bytes(&mut trng, n);
                        });
                    }
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::TiffinP256Public | Opcode::TiffinP256Sign => {
                let sign = matches!(opcode, Opcode::TiffinP256Sign);
                let sender = msg.sender.pid().map(|p| p.get());
                let caller = tiffin_apps.iter().find(|(pid, _)| Some(*pid) == sender).map(|(_, id)| id);
                if let Some(mem) = msg.body.memory_message_mut() {
                    let page: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
                    if page.len() >= keystore_api::tiffin::P256Op::LEN {
                        tiffin_keys.p256(caller, page, sign);
                    }
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::TiffinRandom => {
                use keystore_api::tiffin::{KeyResult, RandomOp};
                let sender = msg.sender.pid().map(|p| p.get());
                let verified = tiffin_apps.iter().any(|(pid, id)| Some(*pid) == sender && id.verified());
                if let Some(mem) = msg.body.memory_message_mut() {
                    let page: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
                    if page.len() >= RandomOp::LEN {
                        if verified {
                            let mut out = zeroize::Zeroizing::new([0u8; 32]);
                            let xns = xous_names::XousNames::new().unwrap();
                            let mut trng = bao1x_hal_service::trng::Trng::new(&xns).unwrap();
                            rand::RngCore::fill_bytes(&mut trng, &mut out[..]);
                            RandomOp::answer(page, KeyResult::Ok, &out);
                        } else {
                            RandomOp::answer(page, KeyResult::NoIdentity, &[0; 32]);
                        }
                    }
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::TiffinData => {
                let sender = msg.sender.pid().map(|p| p.get());
                let caller = tiffin_apps.iter().find(|(pid, _)| Some(*pid) == sender).map(|(_, id)| id);
                if let Some(mem) = msg.body.memory_message_mut() {
                    let page: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
                    if page.len() >= keystore_api::tiffin_data::data_op::LEN {
                        match app_data.as_mut() {
                            Some(d) => d.handle(caller, page, &mut rram, &tiffin_keys, |n| {
                                let xns = xous_names::XousNames::new().unwrap();
                                let mut trng = bao1x_hal_service::trng::Trng::new(&xns).unwrap();
                                rand::RngCore::fill_bytes(&mut trng, n);
                            }),
                            None => keystore_api::tiffin_data::data_op::answer(
                                page,
                                keystore_api::tiffin_data::data_op::NOT_READY,
                                &[],
                            ),
                        }
                    }
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::TiffinPermissionsOf => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    let pid = scalar.arg1;
                    let (status, perms) = tiffin_apps
                        .iter()
                        .find(|(p, _)| *p as usize == pid)
                        .map(|(_, id)| (id.status as usize, id.permissions as usize))
                        .unwrap_or((keystore_api::tiffin::STATUS_UNKNOWN as usize, 0));
                    scalar.arg1 = status;
                    scalar.arg2 = if status == keystore_api::tiffin::STATUS_VERIFIED as usize { perms } else { 0 };
                    scalar.arg3 = tiffin_runtime.contains(&(pid as u8)) as usize;
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::TiffinListApps => {
                if let Some(mem) = msg.body.memory_message_mut() {
                    let page: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
                    keystore_api::tiffin::write_app_table(page, &tiffin_apps, &tiffin_runtime);
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::TiffinWalletNode => {
                let sender = msg.sender.pid().map(|p| p.get());
                let caller = tiffin_apps.iter().find(|(pid, _)| Some(*pid) == sender).map(|(_, id)| id);
                if let Some(mem) = msg.body.memory_message_mut() {
                    let page: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
                    if page.len() >= keystore_api::tiffin::WalletOp::LEN {
                        tiffin_keys.wallet_node(caller, page);
                    }
                }
            }
            #[cfg(not(feature = "board-dabao"))]
            Opcode::TiffinWhoAmI
            | Opcode::TiffinX25519Public
            | Opcode::TiffinX25519Agree
            | Opcode::TiffinPermissionsOf
            | Opcode::TiffinListApps
            | Opcode::TiffinSeal
            | Opcode::TiffinUnseal
            | Opcode::TiffinP256Public
            | Opcode::TiffinP256Sign
            | Opcode::TiffinRandom
            | Opcode::TiffinData
            | Opcode::TiffinWalletNode
            | Opcode::TiffinRegisterApp
            | Opcode::TiffinUnregisterApp
            | Opcode::TiffinStore => {}
            Opcode::InvalidCall => {
                log::error!("Invalid call in keystore: {:?}", opcode);
            }
        }
    }
}

/// Services of the kernel image may use everything. Detached apps may read public state
/// (including other apps' permissions, which the signed bundle already publishes) and use the
/// Tiffin key service, which answers each caller for itself; everything else (wrap/unwrap oracles,
/// the ephemeral key, raw app keys, flags, bootwait, counters) needs the `keystore-admin`
/// permission in the app's verified manifest.
#[cfg(feature = "board-dabao")]
fn caller_allowed(
    sender: Option<xous::PID>,
    opcode: &Opcode,
    apps: &[(u8, keystore_api::tiffin::Identity)],
) -> bool {
    let pid = sender.map(|p| p.get());
    if bao1x_hal::board::is_service_pid(pid.map(|p| p as u32)) {
        return true;
    }
    if matches!(
        opcode,
        Opcode::IsDeveloper
            | Opcode::GetFlags
            | Opcode::GetOneWayCounter
            | Opcode::TiffinWhoAmI
            | Opcode::TiffinX25519Public
            | Opcode::TiffinX25519Agree
            | Opcode::TiffinPermissionsOf
            | Opcode::TiffinListApps
            | Opcode::TiffinSeal
            | Opcode::TiffinUnseal
            | Opcode::TiffinP256Public
            | Opcode::TiffinP256Sign
            | Opcode::TiffinRandom
            | Opcode::TiffinData
            | Opcode::TiffinWalletNode
    ) {
        return true;
    }
    // giving processes identities is for the app manager (a service) only, never an app
    if matches!(opcode, Opcode::TiffinRegisterApp | Opcode::TiffinUnregisterApp | Opcode::TiffinStore) {
        return false;
    }
    apps.iter().any(|(p, id)| {
        Some(*p) == pid && id.verified() && id.permissions & tiffin_manifest::perm::KEYSTORE_ADMIN != 0
    })
}

// bao1x-hal duplicates these so services can ask without depending on keystore-api
#[cfg(feature = "board-dabao")]
const _: () = assert!(Opcode::TiffinPermissionsOf as usize == bao1x_hal::board::TIFFIN_PERMISSIONS_OF_OPCODE);
