mod api;
mod debug;
#[cfg(target_os = "xous")]
mod hw;
#[cfg(not(target_os = "xous"))]
mod main_hosted;
mod mappings;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod tiffin_hid;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod demux;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod router;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod fido;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod presence;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod touch;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod manager;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod diag;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod ccid;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod ccid_class;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod functions;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod usbif;
#[cfg(all(target_os = "xous", feature = "board-dabao"))]
mod sha512;

#[derive(num_derive::FromPrimitive, num_derive::ToPrimitive, Debug)]
#[cfg(target_os = "xous")]
enum TimeoutOp {
    Pump,
    InvalidCall,
    Quit,
}

#[derive(Debug)]
#[cfg(target_os = "xous")]
enum SerialListenMode {
    // this just causes data incoming to be printed to the debug log; it is the default
    NoListener,
    // this assumes there will be a CR/LF character to delimit lines (the `char` arg), and
    // will buffer data until two conditions are met: 1) a listener is hooked and 2) a CR/LF is received.
    // This will "infinitely" buffer incoming characters if no listener is hooked.
    AsciiListener(Option<char>),
    // this will simply buffer the data until the `usize` argument is met and passes it back to
    // hooked listener. If this mode is set and there is no listener, it will buffer data "indefinitely"
    // (e.g. until local heap is exhausted and the system panics)
    BinaryListener,
    // this will take any serial input and pass it on as if one was typing at the console
    ConsoleListener,
}

fn main() -> ! {
    #[cfg(target_os = "xous")]
    main_hw();
    #[cfg(not(target_os = "xous"))]
    main_hosted::main_hosted();
}

#[cfg(target_os = "xous")]
pub(crate) fn main_hw() -> ! {
    use core::convert::TryFrom;
    use core::num::NonZeroU8;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::collections::VecDeque;
    // Install a local panic handler
    #[cfg(feature = "debug-print-usb")]
    use std::panic;
    use std::sync::Arc;

    use api::*;
    use bao1x_api::IoGpio;
    use bao1x_api::keyboard::KeyMap;
    #[cfg(all(feature = "board-baosec", not(feature = "oem-baosec-lite")))]
    use bao1x_hal::axp2101::VbusIrq;
    use bao1x_hal::usb::driver::{CorigineUsb, CorigineWrapper};
    use hw::{Bao1xUsb, UsbIrqReq};
    use num_traits::*;
    use packed_struct::PackedStructSlice;
    use usb_device::class_prelude::*;
    use utralib::{AtomicCsr, utra};
    use xous::msg_scalar_unpack;
    use xous_ipc::Buffer;
    use xous_usb_hid::device::fido::RawFidoReport;
    use xous_usb_hid::page::Keyboard;

    #[cfg(feature = "usbd-debug")]
    bao1x_hal::claim_duart();

    #[cfg(feature = "debug-print-usb")]
    panic::set_hook(Box::new(|info| {
        crate::println!("{}", info);
    }));

    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("my PID is {}", xous::process::id());
    // the loader reserves the touch pads' BIO FIFO pages for this PID
    #[cfg(feature = "board-dabao")]
    assert_eq!(
        xous::process::id() as u32,
        bao1x_hal::board::USB_SERVICE_PID,
        "image layout changed: update bao1x_hal::board::USB_SERVICE_PID and the loader's USB_PID"
    );

    let xns = xous_names::XousNames::new().unwrap();
    let usbdev_sid = xns.register_name(api::SERVER_NAME_USB_DEVICE, None).expect("can't register server");
    let cid = xous::connect(usbdev_sid).expect("couldn't create suspend callback connection");
    log::trace!("registered with NS -- {:?}", usbdev_sid);
    let tt = ticktimer::Ticktimer::new().unwrap();

    let serial_number = std::env::vars()
        .find(|(key, _value)| key == "PUBLIC_SERIAL")
        .map(|(_key, value)| value)
        .expect("Missing PUBLIC_SERIAL in environment");

    let native_kbd = bao1x_api::keyboard::Keyboard::new(&xns).expect("couldn't connect to keyboard service");

    let usb_mapping = xous::syscall::map_memory(
        xous::MemoryAddress::new(bao1x_hal::usb::utra::CORIGINE_USB_BASE),
        None,
        bao1x_hal::usb::utra::CORIGINE_USB_LEN,
        xous::MemoryFlags::R | xous::MemoryFlags::W,
    )
    .expect("couldn't reserve register pages");
    let ifram_range = xous::syscall::map_memory(
        xous::MemoryAddress::new(bao1x_hal::usb::driver::CRG_UDC_MEMBASE),
        xous::MemoryAddress::new(bao1x_hal::usb::driver::CRG_UDC_MEMBASE), /* make P & V addresses
                                                                            * line up */
        bao1x_hal::usb::driver::CRG_IFRAM_PAGES * 0x1000,
        xous::MemoryFlags::R | xous::MemoryFlags::W,
    )
    .expect("couldn't allocate IFRAM pages");
    assert!(
        bao1x_hal::usb::driver::CRG_UDC_TOTAL_MEM_LEN <= bao1x_hal::usb::driver::CRG_IFRAM_PAGES * 0x1000
    );
    log::debug!(
        "total memory len: {:x}, allocated: {:x}",
        bao1x_hal::usb::driver::CRG_UDC_TOTAL_MEM_LEN,
        bao1x_hal::usb::driver::CRG_IFRAM_PAGES * 0x1000
    );
    let irq_range = xous::syscall::map_memory(
        xous::MemoryAddress::new(utra::irqarray1::HW_IRQARRAY1_BASE),
        None,
        0x1000,
        xous::MemoryFlags::R | xous::MemoryFlags::W,
    )
    .expect("couldn't allocate IRQ1 pages");
    let usb = AtomicCsr::new(usb_mapping.as_ptr() as *mut u32);
    let irq_csr = AtomicCsr::new(irq_range.as_ptr() as *mut u32);
    log::debug!("IRQ1 csr: {:x} -> {:x}", utra::irqarray1::HW_IRQARRAY1_BASE, unsafe {
        irq_csr.base() as usize
    });

    let mut corigine_usb =
        unsafe { CorigineUsb::new(ifram_range.as_ptr() as usize, usb.clone(), irq_csr.clone()) };
    corigine_usb.reset(); // initial reset of the core; we want some time to pass before doing the next items

    // safety: this is only safe because we will actually claim the IRQ after all the initializations are
    // done, and we promise not to enable interrupts until that time, either.
    unsafe {
        corigine_usb.irq_claimed();
        log::debug!("claimed irq");
    }
    let cw = CorigineWrapper::new(corigine_usb);
    let usb_alloc = UsbBusAllocator::new(cw.clone());

    // Notes:
    //  - Most drivers would `Box()` the hardware management structure to make sure the compiler doesn't move
    //    its location. However, we can't do this here because we are trying to maintain compatibility with
    //    another crate that implements the USB stack which can't handle Box'd structures.
    //  - It is safe to call `.init()` repeatedly because within `init()` we have an atomic bool that tracks
    //    if the interrupt handler has been hooked, and ignores further requests to hook it.
    #[cfg(feature = "board-dabao")]
    let mut router = router::Router::new();
    #[cfg(feature = "board-dabao")]
    router.boot_usb();
    let mut cu = Box::new(Bao1xUsb::new(
        usb.clone(), irq_csr.clone(), cid, cw, &usb_alloc, &serial_number,
        #[cfg(feature = "board-dabao")]
        &router.usb.sel,
    ));
    cu.init();

    // Serial driver variables
    let mut serial_listener: Option<xous::MessageEnvelope> = None;
    let mut serial_listen_mode: SerialListenMode = SerialListenMode::NoListener;
    let mut serial_buf = Vec::<u8>::new();
    let mut serial_rx_trigger = false; // when true, the condition was met to pass data to the listener (but the listener was not yet installed)

    // under the theory that PIDs cannot be forged.
    // also if someone commandeers a process, all bets are off within that process (this is a general
    // statement)
    let mut fido_listener_pid: Option<NonZeroU8> = None;
    let mut fido_listener: Option<xous::MessageEnvelope> = None;
    let mut fido_rx_queue: VecDeque<[u8; 64]> = VecDeque::new();

    let mut autotype_delay_ms = 30;

    // event observer connection
    let mut observer_conn: Option<xous::CID> = None;
    let mut observer_op: Option<usize> = None;

    // manage FIDO Rx timeouts -- not tested yet
    let to_server = xous::create_server().unwrap();
    let to_conn = xous::connect(to_server).unwrap();
    // we don't have AtomicU64 on this platform, so we suffer from a rollover condition in timeouts once every
    // 46 days this manifests as a timeout that happens to be scheduled on the rollover being rounded to a
    // max limit timeout of 5 seconds, and/or an immediate timeout happening during the 5 seconds before
    // the 46-day limit
    let target_time_lsb = Arc::new(AtomicU32::new(0));
    let to_run = Arc::new(AtomicBool::new(false));
    const MAX_TIMEOUT_LIMIT_MS: u32 = 5000;
    const POLL_INTERVAL_MS: u64 = 50;
    std::thread::spawn({
        let cid = cid;
        let to_conn = to_conn;
        let target_time_lsb = target_time_lsb.clone();
        let to_run = to_run.clone();
        move || {
            let tt = ticktimer::Ticktimer::new().unwrap();
            let mut msg_opt = None;
            let mut return_type = 0;
            let mut next_wake = tt.elapsed_ms();
            loop {
                xous::reply_and_receive_next_legacy(to_server, &mut msg_opt, &mut return_type).unwrap();
                let msg = msg_opt.as_mut().unwrap();
                // loop only consumes CPU time when a timeout is active. Once it has timed out,
                // it will wait for a new pump call.
                let now = tt.elapsed_ms();
                let opcode =
                    num_traits::FromPrimitive::from_usize(msg.body.id()).unwrap_or(TimeoutOp::InvalidCall);
                log::debug!("Timeout thread: {:?}", opcode);
                match opcode {
                    TimeoutOp::Pump => {
                        if to_run.load(Ordering::SeqCst) {
                            let tt_lsb = target_time_lsb.load(Ordering::SeqCst);
                            if tt_lsb >= (now as u32) || (now as u32) - tt_lsb > MAX_TIMEOUT_LIMIT_MS
                            // limits rollover case
                            {
                                xous::try_send_message(
                                    cid,
                                    xous::Message::new_scalar(
                                        Opcode::U2fRxTimeout.to_usize().unwrap(),
                                        0,
                                        0,
                                        0,
                                        0,
                                    ),
                                )
                                .ok();
                                // no need to set to_run to `false` because a Pump message isn't initiated;
                                // the loop de-facto stops from a lack of new Pump messages
                            } else {
                                if next_wake <= now {
                                    next_wake = now + POLL_INTERVAL_MS;
                                    tt.sleep_ms(POLL_INTERVAL_MS as usize).ok();
                                    xous::try_send_message(
                                        to_conn,
                                        xous::Message::new_scalar(
                                            TimeoutOp::Pump.to_usize().unwrap(),
                                            0,
                                            0,
                                            0,
                                            0,
                                        ),
                                    )
                                    .ok();
                                } else {
                                    // don't issue more wakeups if we already have a wakeup scheduled
                                }
                            }
                        }
                    }
                    TimeoutOp::Quit => {
                        if let Some(scalar) = msg.body.scalar_message_mut() {
                            scalar.id = 0;
                            scalar.arg1 = 1;
                            break;
                        }
                    }
                    TimeoutOp::InvalidCall => {
                        log::error!(
                            "Unknown opcode received in FIDO Rx timeout handler: {:?}",
                            msg.body.id()
                        );
                    }
                }
            }
            // safety: server must have no pending blocking messages or lent pages
            unsafe {
                xous::destroy_server(to_server).unwrap();
            }
        }
    });

    let iox = bao1x_api::IoxHal::new();
    #[cfg(all(feature = "board-baosec", not(feature = "oem-baosec-lite")))]
    let mut i2c = bao1x_hal::i2c::I2c::new();
    #[cfg(all(feature = "board-baosec", not(feature = "oem-baosec-lite")))]
    let pmic = {
        log::info!("Registering PMIC handler to detect USB plug/unplug events");
        bao1x_hal::board::setup_pmic_irq(
            &iox,
            api::SERVER_NAME_USB_DEVICE,
            Opcode::PmicIrq.to_usize().unwrap(),
        );
        let mut pmic = bao1x_hal::axp2101::Axp2101::new(&mut i2c).expect("couldn't open PMIC");
        pmic.setup_vbus_irq(&mut i2c, bao1x_hal::axp2101::VbusIrq::Remove).expect("couldn't setup IRQ");
        pmic
    };

    let (se0_port, se0_pin) = bao1x_hal::board::setup_usb_pins(&iox);
    iox.set_gpio_pin_dir(se0_port, se0_pin, bao1x_api::IoxDir::Input); // release SE0 state, allowing for enumeration
    // NOTE: if SE0 is required, the KPC has to be un-configured to allow the SE0 I/O to actually be driven

    let mut key_map = KeyMap::Qwerty;

    log::debug!("Entering main loop");

    #[cfg(feature = "board-dabao")]
    let mut app_perms = bao1x_hal::board::AppPermissions::new();
    #[cfg(feature = "board-dabao")]
    let mut frame_decoder = tiffin_frames::Decoder::new();
    // the log server mirrors log lines here from now on (`Opcode::LogString`), for the
    // diagnostics log; the bench console's hook later is the same hook
    #[cfg(feature = "board-dabao")]
    {
        let log_conn = xous::connect(xous::SID::from_bytes(b"xous-log-server ").unwrap()).unwrap();
        match xous::send_message(
            log_conn,
            xous::Message::new_blocking_scalar(
                log_server::api::Opcode::TryHookUsbMirror.to_usize().unwrap(),
                0,
                0,
                0,
                0,
            ),
        ) {
            Ok(xous::Result::Scalar1(1)) => {}
            _ => log::warn!("diagnostics log: no mirror from the log server"),
        }
    }
    /// Queues one reply frame for the host. A host that isn't reading loses the frame once
    /// the queue is full (two frames). Frames are never logged.
    #[cfg(feature = "board-dabao")]
    fn send_frame(cu: &mut hw::Bao1xUsb, frame: &[u8]) {
        if cu.device.state() != usb_device::device::UsbDeviceState::Configured {
            return;
        }
        if !cu.frames_send(frame) {
            log::warn!("router: host not reading, a {}-byte frame dropped", frame.len());
        }
    }
    /// Sends what the smart card reader has for the computer.
    #[cfg(feature = "board-dabao")]
    fn ccid_flush(cu: &mut hw::Bao1xUsb, router: &mut router::Router) {
        for m in router.usb.take_out() {
            if cu.device.state() == usb_device::device::UsbDeviceState::Configured && !cu.ccid_send(&m) {
                log::warn!("reader: host not reading, a message dropped");
            }
        }
    }
    // start the stored apps once the key service and the boot apps are up
    #[cfg(feature = "board-dabao")]
    std::thread::spawn(move || {
        let tt = ticktimer::Ticktimer::new().unwrap();
        tt.sleep_ms(3000).ok();
        xous::send_message(cid, xous::Message::new_scalar(Opcode::StoreBoot.to_usize().unwrap(), 0, 0, 0, 0)).ok();
        // then, every second: apps that ended are reported and restarted (manager.rs)
        loop {
            tt.sleep_ms(1000).ok();
            xous::try_send_message(cid, xous::Message::new_scalar(Opcode::AppWatch.to_usize().unwrap(), 0, 0, 0, 0))
                .ok();
        }
    });
    // the presence touch pads (touch.rs), started on first use: PB1 approves, PC1 refuses
    #[cfg(feature = "board-dabao")]
    let (mut touch_pad, mut refuse_pad) = touch::pads();
    // FIDO/presence ticker (fido.rs): sends FidoTick every presence::TICK_MS while `ticking`
    #[cfg(feature = "board-dabao")]
    let ticking = Arc::new(AtomicBool::new(false));
    #[cfg(feature = "board-dabao")]
    let tick_cid = {
        let tick_sid = xous::create_server().unwrap();
        let tick_cid = xous::connect(tick_sid).unwrap();
        let ticking = ticking.clone();
        std::thread::spawn(move || {
            let tt = ticktimer::Ticktimer::new().unwrap();
            loop {
                if ticking.load(Ordering::SeqCst) {
                    tt.sleep_ms(presence::TICK_MS as usize).ok();
                    xous::try_send_message(
                        cid,
                        xous::Message::new_scalar(Opcode::FidoTick.to_usize().unwrap(), 0, 0, 0, 0),
                    )
                    .ok();
                } else {
                    // parked until the main loop wakes it
                    xous::receive_message(tick_sid).ok();
                }
            }
        });
        tick_cid
    };
    // starts or stops the ticker to match what presence and the apps' interfaces need
    #[cfg(feature = "board-dabao")]
    let set_ticking = |active: bool| {
        if active && !ticking.swap(true, Ordering::SeqCst) {
            xous::try_send_message(tick_cid, xous::Message::new_scalar(0, 0, 0, 0, 0)).ok();
        } else if !active {
            ticking.store(false, Ordering::SeqCst);
        }
    };
    let mut msg_opt = None;
    loop {
        xous::reply_and_receive_next(usbdev_sid, &mut msg_opt).expect("Error fetching next message");
        let msg = msg_opt.as_mut().unwrap();
        let opcode = num_traits::FromPrimitive::from_usize(msg.body.id()).unwrap_or(Opcode::InvalidCall);
        log::debug!("{:?}", opcode);
        // USB reaches the host: an app that could hook serial or send key codes could read the
        // console or type into the host. On dabao only services and apps whose manifest grants
        // `host-console` may use it; apps will get a framed channel through a router instead.
        // Frames are the exception: they need `usb-frames`, and the router checks each one.
        #[cfg(feature = "board-dabao")]
        let needed = match opcode {
            Opcode::FrameListen | Opcode::FrameReply => tiffin_manifest::perm::USB_FRAMES,
            Opcode::UsbRecv | Opcode::UsbSend | Opcode::ApduRecv | Opcode::ApduReply => tiffin_manifest::perm::USB,
            Opcode::PresenceWait => tiffin_manifest::perm::USER_PRESENCE,
            _ => tiffin_manifest::perm::HOST_CONSOLE,
        };
        #[cfg(feature = "board-dabao")]
        if !app_perms.allows(msg.sender.pid().map(|p| p.get() as u32), needed) {
            log::warn!("refused {:?} from PID {:?}", opcode, msg.sender.pid());
            // the reply at the top of the loop hands the message back unprocessed
            continue;
        }
        if cu.double_lock_detected() {
            log::warn!(
                "Double lock error detected in USB stack. Meditations: services/usb-bao1x/src/hw.rs@226 (composite_handler inner loop) and consider adding more IRQ enable/disable similar to libs/bao1x-hal/src/usb/driver.rs@2549 (write impl)"
            );
        }
        match opcode {
            #[cfg(all(feature = "board-baosec", not(feature = "oem-baosec-lite")))]
            Opcode::PmicIrq => match pmic.get_vbus_irq_status(&mut i2c).unwrap() {
                VbusIrq::Insert => {
                    log::error!("VBUS insert reported by PMIC, but we didn't ask for the event!");
                }
                VbusIrq::Remove => {
                    log::info!("VBUS removed. Resetting stack.");
                    cu.unplug();
                }
                VbusIrq::InsertAndRemove => {
                    panic!("Unexpected report from vbus_irq status");
                }
                VbusIrq::None => {
                    // log::warn!("Received an interrupt but no actual event reported");
                }
            },
            #[cfg(all(feature = "board-baosec", feature = "oem-baosec-lite"))]
            Opcode::PmicIrq => {
                use bao1x_hal::axp2101::VbusIrq;
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    let vbus_irq = VbusIrq::from(scalar.arg1);
                    if vbus_irq == VbusIrq::Remove {
                        cu.unplug();
                    }
                }
            }
            Opcode::U2fRxDeferred => {
                // notify the event listener, if any
                if observer_conn.is_some() && observer_op.is_some() {
                    xous::try_send_message(
                        observer_conn.unwrap(),
                        xous::Message::new_scalar(observer_op.unwrap(), 0, 0, 0, 0),
                    )
                    .ok();
                }

                if fido_listener_pid.is_none() {
                    fido_listener_pid = msg.sender.pid();
                }
                if fido_listener.is_some() {
                    log::error!(
                        "Double-listener request detected. There should only ever by one registered listener at a time."
                    );
                    log::error!(
                        "This will cause an upstream server to misbehave, but not panicing so the problem can be debugged."
                    );
                    // the receiver will get a response with the `code` field still in the `RxWait` state to
                    // indicate the problem
                }
                if fido_listener_pid == msg.sender.pid() {
                    // preferentially pull from the rx queue if it has elements
                    if let Some(data) = fido_rx_queue.pop_front() {
                        log::debug!(
                            "no deferral: ret queued data: {:?} queue len: {}",
                            &data[..8],
                            fido_rx_queue.len() + 1
                        );
                        let mut response = unsafe {
                            Buffer::from_memory_message_mut(msg.body.memory_message_mut().unwrap())
                        };
                        let mut buf = response.to_original::<U2fMsgIpc, _>().unwrap();
                        assert_eq!(buf.code, U2fCode::RxWait, "Expected U2fcode::RxWait in wrapper");
                        buf.data.copy_from_slice(&data);
                        buf.code = U2fCode::RxAck;
                        response.replace(buf).unwrap();
                    } else {
                        log::trace!("registering deferred listener");
                        {
                            // not tested
                            let spec = unsafe {
                                Buffer::from_memory_message_mut(msg.body.memory_message_mut().unwrap())
                            };
                            if let Some(to) = spec.to_original::<U2fMsgIpc, _>().unwrap().timeout_ms {
                                let target = tt.elapsed_ms() + to;
                                target_time_lsb.store(target as u32, Ordering::SeqCst); // this will keep updating the target time later and later
                                // run must always be set *after* target time is updated, because there is
                                // always a chance we timed out and checked
                                // target time between these two steps
                                to_run.store(true, Ordering::SeqCst);
                                xous::try_send_message(
                                    to_conn,
                                    xous::Message::new_scalar(
                                        TimeoutOp::Pump.to_usize().unwrap(),
                                        0,
                                        0,
                                        0,
                                        0,
                                    ),
                                )
                                .ok();
                            }
                        };
                        fido_listener = msg_opt.take();
                    }
                } else {
                    log::warn!(
                        "U2F interface capability is locked on first use; additional servers are ignored: {:?}",
                        msg.sender
                    );
                    let mut buffer =
                        unsafe { Buffer::from_memory_message_mut(msg.body.memory_message_mut().unwrap()) };
                    let mut u2f_ipc = buffer.to_original::<U2fMsgIpc, _>().unwrap();
                    u2f_ipc.code = U2fCode::Denied;
                    buffer.replace(u2f_ipc).unwrap();
                }
            }
            // Note: not tested
            Opcode::U2fRxTimeout => {
                // put the lock in its own scope so we release it as soon as we've taken the message
                let maybe_listener = { fido_listener.take() };
                if let Some(mut listener) = maybe_listener {
                    let mut response = unsafe {
                        Buffer::from_memory_message_mut(listener.body.memory_message_mut().unwrap())
                    };
                    let mut buf = response.to_original::<U2fMsgIpc, _>().unwrap();
                    assert_eq!(buf.code, U2fCode::RxWait, "Expected U2fcode::RxWait in wrapper");
                    buf.code = U2fCode::RxTimeout;
                    response.replace(buf).unwrap();
                }
            }
            Opcode::IrqFidoRx => {
                if let Some(raw_report) = cu.hid_packet.pop_front() {
                    let u2f_report = HIDReport(raw_report);
                    if let Some(mut listener) = fido_listener.take() {
                        let mut response = unsafe {
                            Buffer::from_memory_message_mut(listener.body.memory_message_mut().unwrap())
                        };
                        let mut deferred_buf = response.to_original::<U2fMsgIpc, _>().unwrap();

                        deferred_buf.data.copy_from_slice(&u2f_report.0);
                        log::trace!("ret deferred data {:x?}", &u2f_report.0[..8]);
                        deferred_buf.code = U2fCode::RxAck;
                        response.replace(deferred_buf).unwrap();
                    } else {
                        crate::println!("Got U2F packet, but no server to respond...queuing.");
                        fido_rx_queue.push_back(u2f_report.0);
                    }
                } else {
                    // I *think* this is harmless, can remove this later on if protocol is robust
                    log::warn!("got IrqFidoRx but no data");
                }
            }
            Opcode::U2fTx => {
                if fido_listener_pid.is_none() {
                    fido_listener_pid = msg.sender.pid();
                }
                let mut buffer =
                    unsafe { Buffer::from_memory_message_mut(msg.body.memory_message_mut().unwrap()) };
                let mut u2f_ipc = buffer.to_original::<U2fMsgIpc, _>().unwrap();
                if cu.device.state() != usb_device::device::UsbDeviceState::Configured {
                    log::warn!("U2fTx: HANGUP");
                    u2f_ipc.code = U2fCode::Hangup;
                    buffer.replace(u2f_ipc).unwrap();
                    continue;
                }
                if fido_listener_pid == msg.sender.pid() {
                    let mut u2f_msg = RawFidoReport::default();
                    assert_eq!(u2f_ipc.code, U2fCode::Tx, "Expected U2fCode::Tx in wrapper");
                    u2f_msg.packet.copy_from_slice(&u2f_ipc.data);
                    {
                        // scope this so the borrow is released before the IRQ is tripped
                        cu.fido_tx_queue.borrow_mut().push_back(u2f_msg);
                    }
                    cu.sw_irq(UsbIrqReq::FidoTx);
                    // ensure that the interrupt has happened, because the interrupt can create
                    // concurrency issues on the fido_tx_queue if we've re-entered this function
                    // before the interrupt has processed
                    while !cu.irq_serviced.load(Ordering::SeqCst) {
                        xous::yield_slice();
                    }
                    // clear the serviced flag here - this is OK because this is the only other thread
                    // that can access the variable.
                    cu.irq_serviced.store(false, Ordering::SeqCst);
                    log::debug!("enqueued U2F packet {:x?}", u2f_ipc.data);
                    u2f_ipc.code = U2fCode::TxAck;
                } else {
                    u2f_ipc.code = U2fCode::Denied;
                }
                buffer.replace(u2f_ipc).unwrap();
            }
            // Apps' own USB interfaces (usbif.rs). The gate above checked `usb`; the router checks
            // the caller is the stored app the interface was given to.
            #[cfg(feature = "board-dabao")]
            Opcode::UsbRecv => {
                let pid = msg.sender.pid().map_or(0, |p| p.get());
                let Some(p) = fido::port_page(msg) else { continue };
                let index = fido::port::index(p);
                let Some(t) = router.usb_claim(pid, index) else {
                    fido::port::code(p, fido::port::DENIED);
                    continue;
                };
                router.usb.recv(t, &mut msg_opt, tt.elapsed_ms());
                set_ticking(router.ticking());
            }
            #[cfg(feature = "board-dabao")]
            Opcode::UsbSend => {
                let pid = msg.sender.pid().map_or(0, |p| p.get());
                let Some(p) = fido::port_page(msg) else { continue };
                let index = fido::port::index(p);
                let Some(t) = router.usb_claim(pid, index) else {
                    fido::port::code(p, fido::port::DENIED);
                    continue;
                };
                let code = match fido::port::data(p) {
                    Some(d) if d.len() <= router.usb.max_report(t) => {
                        if cu.device.state() != usb_device::device::UsbDeviceState::Configured {
                            fido::port::HANGUP
                        } else if !router.usb_send_allowed(pid, t, d, tt.elapsed_ms()) {
                            fido::port::NEEDS_TOUCH
                        } else {
                            let sent = match t {
                                usbif::Target::Ledger => {
                                    let mut r = [0u8; tiffin_hid::REPORT_LEN];
                                    r[..d.len()].copy_from_slice(d);
                                    cu.ledger_send(&[r])
                                }
                                usbif::Target::Hid(i) => cu.hid_send(i, d),
                            };
                            if sent { fido::port::OK } else { fido::port::BUSY }
                        }
                    }
                    _ => fido::port::TOO_LONG,
                };
                fido::port::code(p, code);
            }
            #[cfg(feature = "board-dabao")]
            Opcode::IrqHidRx => {
                while let Some((i, n, r)) = cu.hid_take() {
                    router.usb.hid_incoming(i as usize, &r[..n as usize]);
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::IrqLedgerRx => {
                while let Some(r) = cu.ledger_take() {
                    router.usb.ledger_incoming(&r);
                }
            }
            // The smart card reader (ccid.rs): APDUs for the applets apps declare.
            #[cfg(feature = "board-dabao")]
            Opcode::ApduRecv => {
                let pid = msg.sender.pid().map_or(0, |p| p.get());
                let Some(p) = fido::port_page(msg) else { continue };
                match router.usb_owner(pid).filter(|o| router.usb.has_applet(o)) {
                    Some(owner) => router.usb.apdu_recv(pid, owner, &mut msg_opt, tt.elapsed_ms()),
                    None => fido::port::code(p, fido::port::DENIED),
                }
                set_ticking(router.ticking());
            }
            #[cfg(feature = "board-dabao")]
            Opcode::ApduReply => {
                let pid = msg.sender.pid().map_or(0, |p| p.get());
                let Some(p) = fido::port_page(msg) else { continue };
                let code = match fido::port::data(p) {
                    Some(d) => {
                        let d = d.to_vec();
                        router.usb.apdu_reply(pid, &d)
                    }
                    None => fido::port::TOO_LONG,
                };
                if let Some(p) = fido::port_page(msg) {
                    fido::port::code(p, code);
                }
                ccid_flush(&mut cu, &mut router);
                set_ticking(router.ticking());
            }
            #[cfg(feature = "board-dabao")]
            Opcode::IrqCcidRx => {
                while let Some(packet) = cu.ccid_take() {
                    router.ccid_packet(&packet, tt.elapsed_ms());
                }
                ccid_flush(&mut cu, &mut router);
                set_ticking(router.ticking());
            }
            #[cfg(feature = "board-dabao")]
            Opcode::PresenceWait => {
                let pid = msg.sender.pid().map_or(0, |p| p.get());
                router.presence_wait(&mut msg_opt, pid, tt.elapsed_ms());
                set_ticking(router.ticking());
            }
            // bench builds only: whoever reaches the serial console approves anything
            #[cfg(feature = "bench")]
            Opcode::PresenceSimulate => {
                use crate::presence::Simulated;
                let what = match msg.body.scalar_message().map_or(0, |m| m.arg1) {
                    1 => Simulated::Hold,
                    2 => Simulated::Refuse,
                    _ => Simulated::Press,
                };
                log::info!("presence: simulated {:?}", what);
                router.fido.simulate_press(tt.elapsed_ms(), what);
                if let Some(reply) = router.touch_answered() {
                    send_frame(&mut cu, &reply);
                }
                set_ticking(router.ticking());
            }
            #[cfg(feature = "board-dabao")]
            Opcode::FidoTick => {
                let resets = cu.resets.load(Ordering::SeqCst);
                let now = tt.elapsed_ms();
                router.fido.tick(
                    now,
                    || iox.get_gpio_pin_value(se0_port, se0_pin) == bao1x_api::IoxValue::Low,
                    || touch_pad.sample(now),
                    || refuse_pad.sample(now),
                    resets,
                );
                router.usb.tick(now);
                ccid_flush(&mut cu, &mut router);
                if let Some(reply) = router.touch_answered() {
                    send_frame(&mut cu, &reply);
                }
                set_ticking(router.ticking());
            }
            Opcode::SendKeyCode => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    if cu.device.state() != usb_device::device::UsbDeviceState::Configured {
                        continue;
                    }

                    let code0 = scalar.arg1;
                    let code1 = scalar.arg2;
                    let code2 = scalar.arg3;
                    let autoup = scalar.arg4;
                    if code0 != 0 {
                        cu.kbd_tx_queue.borrow_mut().push_back(match key_map {
                            KeyMap::Dvorak => mappings::char_to_hid_code_dvorak(code0 as u8 as char)[0],
                            _ => mappings::char_to_hid_code_us101(code0 as u8 as char)[0],
                        });
                    }
                    if code1 != 0 {
                        cu.kbd_tx_queue.borrow_mut().push_back(match key_map {
                            KeyMap::Dvorak => mappings::char_to_hid_code_dvorak(code1 as u8 as char)[0],
                            _ => mappings::char_to_hid_code_us101(code1 as u8 as char)[0],
                        });
                    }
                    if code2 != 0 {
                        cu.kbd_tx_queue.borrow_mut().push_back(match key_map {
                            KeyMap::Dvorak => mappings::char_to_hid_code_dvorak(code2 as u8 as char)[0],
                            _ => mappings::char_to_hid_code_us101(code2 as u8 as char)[0],
                        });
                    }
                    let auto_up = if autoup == 1 { true } else { false };
                    // kbd_tx_queue borrow_mut() should be out of scope before the IRQ is fired
                    cu.sw_irq(UsbIrqReq::KbdTx);
                    tt.sleep_ms(autotype_delay_ms).ok();
                    if auto_up {
                        {
                            // ensure borrow_mut() is scoped out before IRQ is fired
                            cu.kbd_tx_queue.borrow_mut().push_back(Keyboard::NoEventIndicated);
                        }
                        cu.sw_irq(UsbIrqReq::KbdTx);
                        tt.sleep_ms(autotype_delay_ms).ok();
                    }
                    scalar.arg1 = 0;
                }
            }
            Opcode::SendString => {
                let mut buffer =
                    unsafe { Buffer::from_memory_message_mut(msg.body.memory_message_mut().unwrap()) };
                let mut usb_send = buffer.to_original::<api::UsbString, _>().unwrap();
                let mut sent = 0;
                if cu.device.state() != usb_device::device::UsbDeviceState::Configured {
                    log::warn!("Aborting send, no USB configured");
                    usb_send.sent = Some(0);
                    buffer.replace(usb_send).unwrap();
                    continue;
                }

                // check keymap on every call because we may need to toggle this for e.g. plugging
                // into a new host with a different map
                for ch in usb_send.s.as_str().chars() {
                    // ASSUME: user's keyboard type matches the preference on their Precursor device.
                    let codes = match key_map {
                        KeyMap::Dvorak => mappings::char_to_hid_code_dvorak(ch),
                        _ => mappings::char_to_hid_code_us101(ch),
                    };
                    for code in codes {
                        cu.kbd_tx_queue.borrow_mut().push_back(code);
                    }
                    // key down
                    cu.sw_irq(UsbIrqReq::KbdTx);
                    tt.sleep_ms(autotype_delay_ms).ok();
                    // key up
                    {
                        // ensure that borrow_mut() is scoped out before IRQ is fired
                        cu.kbd_tx_queue.borrow_mut().push_back(Keyboard::NoEventIndicated);
                    }
                    cu.sw_irq(UsbIrqReq::KbdTx);
                    tt.sleep_ms(autotype_delay_ms).ok();

                    sent += 1;
                }
                usb_send.sent = Some(sent as _);
                buffer.replace(usb_send).unwrap();
            }
            Opcode::RegisterUsbObserver => {
                let buffer = unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                let ur = buffer.as_flat::<UsbListenerRegistration, _>().unwrap();
                if observer_conn.is_none() {
                    match xns.request_connection_blocking(ur.server_name.as_str()) {
                        Ok(cid) => {
                            observer_conn = Some(cid);
                            observer_op = Some(<u32 as From<u32>>::from(ur.listener_op_id.into()) as usize);
                        }
                        Err(e) => {
                            log::error!("couldn't connect to observer: {:?}", e);
                            observer_conn = None;
                            observer_op = None;
                        }
                    }
                }
            }
            Opcode::SetAutotypeRate => msg_scalar_unpack!(msg, rate, _, _, _, {
                // limit rate to 0.5s delay. Even then, this will probably cause repeated characters because
                // it also adjusts keydown delays
                let checked_rate = if rate > 500 { 500 } else { rate };
                // there is no limit on the minimum rate. good luck if you set it to 0!
                autotype_delay_ms = checked_rate;
            }),
            Opcode::SetLogLevel => msg_scalar_unpack!(msg, level_code, _, _, _, {
                let level = LogLevel::try_from(level_code).unwrap_or(LogLevel::Info);
                match level {
                    LogLevel::Trace => log::set_max_level(log::LevelFilter::Trace),
                    LogLevel::Info => log::set_max_level(log::LevelFilter::Info),
                    LogLevel::Debug => log::set_max_level(log::LevelFilter::Debug),
                    LogLevel::Warn => log::set_max_level(log::LevelFilter::Warn),
                    LogLevel::Err => log::set_max_level(log::LevelFilter::Error),
                }
            }),
            Opcode::IrqSerialRx => {
                if let Some(scalar) = msg.body.scalar_message() {
                    let valid_bytes = scalar.arg1;
                    serial_buf.extend_from_slice(&cu.serial_rx[..valid_bytes]);
                    match serial_listen_mode {
                        SerialListenMode::NoListener => {
                            match std::str::from_utf8(&serial_buf) {
                                Ok(s) => log::info!("No listener ascii: {}", s),
                                Err(_) => {
                                    log::info!("No listener binary: {:x?}", &serial_buf);
                                }
                            }
                            serial_buf.clear();
                        }
                        SerialListenMode::ConsoleListener => {
                            match std::str::from_utf8(&serial_buf) {
                                Ok(s) => {
                                    for c in s.chars() {
                                        native_kbd.inject_key(c);
                                    }
                                }
                                Err(_) => {
                                    log::info!("Non UTF-8 received on console: {:x?}", &serial_buf);
                                }
                            }
                            serial_buf.clear();
                        }
                        SerialListenMode::AsciiListener(maybe_delimiter) => {
                            if let Some(delimiter) = maybe_delimiter {
                                if !delimiter.is_ascii() {
                                    log::warn!(
                                        "Chosen ASCII delimiter {} is not ASCII. Serial receive will not function properly.",
                                        delimiter
                                    );
                                }
                                if !serial_rx_trigger {
                                    // once true, sticks as true
                                    serial_rx_trigger =
                                        serial_buf.iter().find(|&&c| c == (delimiter as u8)).is_some();
                                }
                            } else {
                                serial_rx_trigger = true;
                            }
                            // now see if we should pass it back to the listener (if it is hooked)
                            if serial_rx_trigger && serial_listener.is_some() {
                                let mut rx_msg = serial_listener.take().unwrap();
                                let mut response = unsafe {
                                    Buffer::from_memory_message_mut(rx_msg.body.memory_message_mut().unwrap())
                                };
                                let mut buf = response.to_original::<UsbSerialAscii, _>().unwrap();
                                use std::fmt::Write; // is this really the best way to do it? probably not.
                                write!(buf.s, "{}", std::string::String::from_utf8_lossy(&serial_buf)).ok();

                                response.replace(buf).unwrap();
                                // the rx_msg will drop and respond to the listener
                                serial_rx_trigger = false;
                                serial_buf.clear();
                            }
                        }
                        SerialListenMode::BinaryListener => {
                            match serial_listener.take() {
                                Some(mut rx_msg) => {
                                    let mut response = unsafe {
                                        Buffer::from_memory_message_mut(
                                            rx_msg.body.memory_message_mut().unwrap(),
                                        )
                                    };
                                    let mut buf = response.to_original::<UsbSerialBinary, _>().unwrap();
                                    let n = serial_buf.len().min(SERIAL_BINARY_BUFLEN);
                                    let at_most_one_page: Vec<u8> = serial_buf.drain(..n).collect();
                                    buf.d.extend_from_slice(&at_most_one_page);
                                    response.replace(buf).unwrap();
                                    // the rx_msg will drop and respond to the listener
                                }
                                None => {
                                    // do nothing, keep queuing data...
                                }
                            }
                        }
                    }
                }
            }
            Opcode::SerialHookAscii => {
                let maybe_delimiter = {
                    let buffer = unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                    let data = buffer.to_original::<UsbSerialAscii, _>().unwrap();
                    data.delimiter
                };
                serial_listen_mode = SerialListenMode::AsciiListener(maybe_delimiter);
                serial_listener = msg_opt.take();
            }
            Opcode::SerialHookBinary => {
                serial_listen_mode = SerialListenMode::BinaryListener;
                serial_listener = msg_opt.take();
            }
            Opcode::SerialHookConsole => msg_scalar_unpack!(msg, _, _, _, _, {
                let log_conn = xous::connect(xous::SID::from_bytes(b"xous-log-server ").unwrap()).unwrap();
                match xous::send_message(
                    log_conn,
                    xous::Message::new_blocking_scalar(
                        log_server::api::Opcode::TryHookUsbMirror.to_usize().unwrap(),
                        0,
                        0,
                        0,
                        0,
                    ),
                ) {
                    Ok(xous::Result::Scalar1(result)) => {
                        if result == 1 {
                            serial_listen_mode = SerialListenMode::ConsoleListener;
                            // unhook any previous pending listener
                            serial_listener.take();
                        } else {
                            log::error!("Error trying to connect USB console.");
                        }
                    }
                    _ => {
                        log::error!("Could not connect USB console");
                    }
                }
            }),
            Opcode::SerialClearHooks => {
                // it is never harmful to double-unhook this; the dabao keeps the mirror for its log
                #[cfg(not(feature = "board-dabao"))]
                {
                    let log_conn = xous::connect(xous::SID::from_bytes(b"xous-log-server ").unwrap()).unwrap();
                    xous::send_message(
                        log_conn,
                        xous::Message::new_blocking_scalar(
                            log_server::api::Opcode::UnhookUsbMirror.to_usize().unwrap(),
                            0,
                            0,
                            0,
                            0,
                        ),
                    )
                    .ok();
                }

                serial_listen_mode = SerialListenMode::NoListener;
                serial_listener.take();
            }
            Opcode::SerialFlush => msg_scalar_unpack!(msg, _, _, _, _, {
                if cu.device.state() != usb_device::device::UsbDeviceState::Configured {
                    continue;
                }
                // The interrupt handler may access the same usbd-serial state through
                // UsbDevice::poll(), so the flush must use the IRQ-safe wrapper.
                cu.serial_flush_irq_safe().ok();
                // this tries to return any data that's pending within the main loop's buffers
                match serial_listen_mode {
                    SerialListenMode::BinaryListener => {
                        match serial_listener.take() {
                            Some(mut rx_msg) => {
                                let mut response = unsafe {
                                    Buffer::from_memory_message_mut(rx_msg.body.memory_message_mut().unwrap())
                                };
                                let mut buf = response.to_original::<UsbSerialBinary, _>().unwrap();
                                let chars_avail = serial_buf.len().min(SERIAL_BINARY_BUFLEN);
                                buf.d.copy_from_slice(serial_buf.drain(..chars_avail).as_slice());
                                response.replace(buf).unwrap();
                                // the rx_msg will drop and respond to the listener
                            }
                            None => {
                                // do nothing, keep queuing data...
                            }
                        }
                    }
                    SerialListenMode::AsciiListener(_) => {
                        match serial_listener.take() {
                            Some(mut rx_msg) => {
                                let mut response = unsafe {
                                    Buffer::from_memory_message_mut(rx_msg.body.memory_message_mut().unwrap())
                                };
                                let mut buf = response.to_original::<UsbSerialAscii, _>().unwrap();
                                use std::fmt::Write; // is this really the best way to do it? probably not.
                                write!(buf.s, "{}", std::string::String::from_utf8_lossy(&serial_buf)).ok();

                                response.replace(buf).unwrap();
                                // the rx_msg will drop and respond to the listener
                                serial_rx_trigger = false;
                                // what was just handed over must not be handed over again
                                serial_buf.clear();
                            }
                            None => {} // do nothing
                        }
                    }
                    _ => {}
                }
            }),
            Opcode::SerialSendData => {
                if cu.device.state() != usb_device::device::UsbDeviceState::Configured {
                    continue;
                }
                let buffer = unsafe { Buffer::from_memory_message(msg.body.memory_message().unwrap()) };
                let data = buffer.to_original::<UsbSerialBinary, _>().unwrap();

                // This is a best-effort, non-blocking path. Stop at the first short
                // write or error because only a contiguous prefix can be accepted.
                for chunk in data.d.chunks(crate::hw::SERIAL_MAX_PACKET_SIZE) {
                    match cu.serial_write_irq_safe(chunk) {
                        Ok(sent) if sent == chunk.len() => {}
                        Ok(_) | Err(_) => break,
                    }
                }
            }
            Opcode::SerialSendDataBlocking => {
                let mut buffer =
                    unsafe { Buffer::from_memory_message_mut(msg.body.memory_message_mut().unwrap()) };

                let mut request = buffer.to_original::<UsbSerialSend, _>().unwrap();

                if cu.device.state() != usb_device::device::UsbDeviceState::Configured {
                    // The IPC request itself was handled successfully, but no bytes
                    // can be accepted while the USB device is not configured.
                    request.sent = Some(0);
                    buffer.replace(request).unwrap();
                    continue;
                }

                let mut total_sent = 0usize;

                // usbd-serial has a smaller internal transmit buffer than the IPC
                // payload, so submit the request in USB-sized chunks.
                //
                // Only a contiguous prefix is reported as accepted. Stop at the
                // first short write or error and let the caller retry the remainder.
                for chunk in request.d.chunks(crate::hw::SERIAL_MAX_PACKET_SIZE) {
                    match cu.serial_write_irq_safe(chunk) {
                        Ok(sent) => {
                            total_sent += sent;

                            if sent < chunk.len() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }

                request.sent = Some(total_sent as u32);
                buffer.replace(request).unwrap();
            }
            Opcode::LogString => {
                // the logger API is "best effort" only. Because retries and response codes can cause problems
                // in the logger API, if anything goes wrong, we prefer to discard characters rather than get
                // the whole subsystem stuck in some awful recursive error handling hell.
                if let Some(mem_msg) = msg.body.memory_message() {
                    let buffer = unsafe { Buffer::from_memory_message(mem_msg) };
                    match buffer.to_original::<api::UsbString, _>() {
                        Ok(usb_send) => {
                            #[cfg(feature = "board-dabao")]
                            router.log.push(usb_send.s.as_bytes());
                            // release dabao builds have no serial port
                            #[cfg(any(feature = "bench", not(feature = "board-dabao")))]
                            for chunk in
                                usb_send.s.as_bytes().chunks(bao1x_hal::usb::driver::CRG_UDC_APP_BUFSIZE)
                            {
                                cu.serial_write_irq_safe(&chunk).ok();
                            }
                        }
                        _ => {} // silent errors
                    }
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::IrqFramesRx => {
                let bytes = cu.frames_take();
                let mut decoded = Vec::new();
                frame_decoder.push(&bytes, &mut decoded);
                for d in decoded {
                    if let Some(reply) = router.host_frame(d, tt.elapsed_ms()) {
                        send_frame(&mut cu, &reply);
                    }
                }
                // an unload, or an app found ended when another started
                for reply in router.take_ended_replies() {
                    send_frame(&mut cu, &reply);
                }
                ccid_flush(&mut cu, &mut router);
                set_ticking(router.ticking());
            }
            #[cfg(feature = "board-dabao")]
            Opcode::StoreBoot => {
                // only from this process (the boot timer thread)
                if msg.sender.pid().map(|p| p.get() as u32) == Some(xous::process::id() as u32) {
                    router.boot_store();
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::AppWatch => {
                if msg.sender.pid().map(|p| p.get() as u32) == Some(xous::process::id() as u32) {
                    router.app_watch(tt.elapsed_ms());
                    for reply in router.take_ended_replies() {
                        send_frame(&mut cu, &reply);
                    }
                    ccid_flush(&mut cu, &mut router);
                }
            }
            #[cfg(feature = "board-dabao")]
            Opcode::FrameListen => {
                let sender = msg.sender.pid();
                router.listen(sender, msg_opt.take().unwrap());
            }
            #[cfg(feature = "board-dabao")]
            Opcode::FrameReply => {
                if let Some(reply) = router.reply(msg.sender.pid(), msg) {
                    send_frame(&mut cu, &reply);
                }
            }
            Opcode::LinkStatus => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    // to get the raw device state:
                    // cu.device.bus().core().get_device_state()
                    scalar.arg1 = cu.device.state() as usize;
                }
            }
            Opcode::GetLedState => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    let mut code = [0u8; 1];
                    cu.led_state.pack_to_slice(&mut code).unwrap();
                    scalar.arg1 = code[0] as usize;
                }
            }
            Opcode::SetKeyMap => {
                if let Some(scalar) = msg.body.scalar_message_mut() {
                    key_map = KeyMap::from(scalar.arg1);
                }
            }
            Opcode::InvalidCall => {
                log::warn!("Illegal opcode received {:?}", msg);
            }
            Opcode::Quit => {
                log::warn!("Quit received, goodbye world!");
                break;
            }
            _ => {
                log::warn!(
                    "Opcode {:?} not implemented for this version of the USB stack: {:?}",
                    opcode,
                    msg
                );
            }
        }
    }
    // clean up our program
    log::warn!("main loop exit, destroying servers");
    xns.unregister_server(usbdev_sid).unwrap();
    // safety: server must have no pending blocking messages or lent pages
    unsafe {
        xous::destroy_server(usbdev_sid).unwrap();
    }
    log::info!("quitting");
    xous::terminate_process(0)
}
