use alloc::boxed::Box;
use core::ptr::{addr_of, addr_of_mut};

use esp_wifi_sys::c_types::{c_char, c_void};
use portable_atomic::{AtomicBool, Ordering};

use super::ReceivedPacket;
use crate::{
    binary::include::*,
    ble::{
        HCI_OUT_COLLECTOR,
        HciOutCollector,
        btdm::ble_os_adapter_chip_specific::{G_OSI_FUNCS, osi_funcs_s},
    },
    compat::common::{self, ConcurrentQueue, str_from_c},
    hal::ram,
};

#[cfg_attr(esp32c3, path = "os_adapter_esp32c3.rs")]
#[cfg_attr(esp32s3, path = "os_adapter_esp32s3.rs")]
#[cfg_attr(esp32, path = "os_adapter_esp32.rs")]
pub(crate) mod ble_os_adapter_chip_specific;

static PACKET_SENT: AtomicBool = AtomicBool::new(true);
static HCI_SEND_TIMEOUTS: portable_atomic::AtomicU32 = portable_atomic::AtomicU32::new(0);
const SEND_TIMEOUT_US: u64 = 500_000;

#[repr(C)]
struct VhciHostCallbacks {
    // callback used to notify that the host can
    // send packet to controller
    notify_host_send_available: extern "C" fn(),
    // callback used to notify that the
    // controller has a packet to send to
    // the host
    notify_host_recv: extern "C" fn(*mut u8, u16) -> i32,
}

unsafe extern "C" {
    fn btdm_osi_funcs_register(osi_funcs: *const osi_funcs_s) -> i32;
    fn btdm_controller_get_compile_version() -> *const c_char;

    #[cfg(any(esp32c3, esp32s3))]
    fn btdm_controller_init(config_opts: *const esp_bt_controller_config_t) -> i32;

    #[cfg(esp32)]
    fn btdm_controller_init(
        config_mask: u32,
        config_opts: *const esp_bt_controller_config_t,
    ) -> i32;

    fn btdm_controller_enable(mode: esp_bt_mode_t);

    fn API_vhci_host_check_send_available() -> bool;
    fn API_vhci_host_send_packet(data: *const u8, len: u16);
    fn API_vhci_host_register_callback(vhci_host_callbac: *const VhciHostCallbacks) -> i32;
}

static VHCI_HOST_CALLBACK: VhciHostCallbacks = VhciHostCallbacks {
    notify_host_send_available,
    notify_host_recv,
};

extern "C" fn notify_host_send_available() {
    trace!("notify_host_send_available");

    PACKET_SENT.store(true, Ordering::Relaxed);
}

extern "C" fn notify_host_recv(data: *mut u8, len: u16) -> i32 {
    trace!("notify_host_recv {:?} {}", data, len);

    let data = unsafe { core::slice::from_raw_parts(data, len as usize) };

    // A scan hears hundreds of advertisements each second, and whoever reads
    // them can be busy for seconds: those that do not fit are lost, not the memory.
    if matches!(data, [4, 0x3e, _, 2, ..])
        && critical_section::with(|cs| super::BT_RECEIVE_QUEUE.borrow_ref(cs).len()) >= 64
    {
        return 0;
    }

    let packet = ReceivedPacket {
        data: Box::from(data),
    };

    critical_section::with(|cs| {
        let mut queue = super::BT_RECEIVE_QUEUE.borrow_ref_mut(cs);
        queue.push_back(packet);
    });

    super::dump_packet_info(data);

    crate::ble::controller::asynch::hci_read_data_available();

    0
}

type InterruptsFlagType = u32;

static mut G_INTER_FLAGS: [InterruptsFlagType; 10] = [0; 10];

static mut INTERRUPT_DISABLE_CNT: usize = 0;

#[ram]
unsafe extern "C" fn interrupt_enable() {
    unsafe {
        INTERRUPT_DISABLE_CNT -= 1;
        let flags = G_INTER_FLAGS[INTERRUPT_DISABLE_CNT];
        trace!("interrupt_enable {}", flags);
        critical_section::release(core::mem::transmute::<
            InterruptsFlagType,
            critical_section::RestoreState,
        >(flags));
    }
}

#[ram]
unsafe extern "C" fn interrupt_disable() {
    trace!("interrupt_disable");
    unsafe {
        let flags = core::mem::transmute::<critical_section::RestoreState, InterruptsFlagType>(
            critical_section::acquire(),
        );
        G_INTER_FLAGS[INTERRUPT_DISABLE_CNT] = flags;
        INTERRUPT_DISABLE_CNT += 1;
        trace!("interrupt_disable {}", flags);
    }
}

#[ram]
unsafe extern "C" fn task_yield() {
    todo!();
}

unsafe extern "C" fn task_yield_from_isr() {
    todo!();
}

unsafe extern "C" fn semphr_create(max: u32, init: u32) -> *const () {
    unsafe { crate::common_adapter::semphr_create(max, init) as *const () }
}

unsafe extern "C" fn semphr_delete(sem: *const ()) {
    unsafe {
        crate::common_adapter::semphr_delete(sem as *mut crate::binary::c_types::c_void);
    }
}

unsafe extern "C" fn semphr_take(sem: *const (), block_time_ms: u32) -> i32 {
    unsafe {
        crate::common_adapter::semphr_take(
            sem as *mut crate::binary::c_types::c_void,
            block_time_ms,
        )
    }
}

unsafe extern "C" fn semphr_give(sem: *const ()) -> i32 {
    unsafe { crate::common_adapter::semphr_give(sem as *mut crate::binary::c_types::c_void) }
}

unsafe extern "C" fn mutex_create() -> *const () {
    todo!();
}

unsafe extern "C" fn mutex_delete(_mutex: *const ()) {
    todo!();
}

unsafe extern "C" fn mutex_lock(_mutex: *const ()) -> i32 {
    todo!();
}

unsafe extern "C" fn mutex_unlock(_mutex: *const ()) -> i32 {
    todo!();
}

unsafe extern "C" fn queue_create(len: u32, item_size: u32) -> *const () {
    let ptr = common::create_queue(len as i32, item_size as i32);
    ptr.cast()
}

unsafe extern "C" fn queue_delete(queue: *const ()) {
    common::delete_queue(queue as *mut ConcurrentQueue)
}

#[ram]
unsafe extern "C" fn queue_send(queue: *const (), item: *const (), block_time_ms: u32) -> i32 {
    common::send_queued(
        queue as *mut ConcurrentQueue,
        item as *mut c_void,
        block_time_ms,
    )
}

#[ram]
unsafe extern "C" fn queue_send_from_isr(
    _queue: *const (),
    _item: *const (),
    _hptw: *const (),
) -> i32 {
    trace!("queue_send_from_isr {:?} {:?} {:?}", _queue, _item, _hptw);
    // Force to set the value to be false
    unsafe {
        *(_hptw as *mut bool) = false;
    }
    unsafe { queue_send(_queue, _item, 0) }
}

unsafe extern "C" fn queue_recv(queue: *const (), item: *const (), block_time_ms: u32) -> i32 {
    common::receive_queued(
        queue as *mut ConcurrentQueue,
        item as *mut c_void,
        block_time_ms,
    )
}

#[ram]
unsafe extern "C" fn queue_recv_from_isr(
    _queue: *const (),
    _item: *const (),
    _hptw: *const (),
) -> i32 {
    todo!();
}

unsafe extern "C" fn task_create(
    func: *mut crate::binary::c_types::c_void,
    name: *const c_char,
    stack_depth: u32,
    param: *mut crate::binary::c_types::c_void,
    prio: u32,
    handle: *mut crate::binary::c_types::c_void,
    core_id: u32,
) -> i32 {
    unsafe {
        let n = str_from_c(name);
        trace!(
            "task_create {:?} {:?} {} {} {:?} {} {:?} {}",
            func, name, n, stack_depth, param, prio, handle, core_id
        );
    }

    unsafe {
        let task_func = core::mem::transmute::<
            *mut crate::binary::c_types::c_void,
            extern "C" fn(*mut esp_wifi_sys::c_types::c_void),
        >(func);

        let task = crate::preempt::task_create(task_func, param, stack_depth as usize);
        *(handle as *mut usize) = task as usize;
    }

    1
}

unsafe extern "C" fn task_delete(task: *const ()) {
    trace!("task delete called for {:?}", task);

    let task = if task.is_null() {
        crate::preempt::current_task()
    } else {
        task as *mut _
    };
    crate::preempt::schedule_task_deletion(task);
}

#[ram]
unsafe extern "C" fn is_in_isr() -> i32 {
    crate::is_interrupts_disabled() as i32
}

#[ram]
unsafe extern "C" fn cause_sw_intr_to_core(_core: i32, _intr_no: i32) -> i32 {
    #[cfg(any(esp32c3, esp32s3))]
    todo!("cause_sw_intr_to_core is not implemented for this target");

    #[cfg(esp32)]
    {
        trace!("cause_sw_intr_to_core {} {}", _core, _intr_no);
        let intr = 1 << _intr_no;
        unsafe { core::arch::asm!("wsr.intset  {0}", in(reg) intr, options(nostack)) };
        0
    }
}

#[allow(unused)]
#[ram]
unsafe extern "C" fn srand(seed: u32) {
    debug!("!!!! unimplemented srand {}", seed);
}

#[allow(unused)]
#[ram]
unsafe extern "C" fn rand() -> i32 {
    trace!("rand");
    unsafe { crate::common_adapter::random() as i32 }
}

const LPCYCLE_FRACT: u32 = 19;
const LPCYCLE_US: u64 = 2 << LPCYCLE_FRACT;
const MIN_SLEEP_HALF_SLOTS: i32 = 24;
const WAKE_UP_DELAY_HALF_SLOTS: i32 = 8;

#[ram]
unsafe extern "C" fn btdm_lpcycles_2_hus(cycles: u32, error_corr: u32) -> u32 {
    let error_corr = error_corr as *mut u32;
    let mut carry = if error_corr.is_null() {
        0
    } else {
        u64::from(unsafe { error_corr.read() })
    };
    carry += LPCYCLE_US * u64::from(cycles) * 2;
    let half_us = carry >> LPCYCLE_FRACT;
    if !error_corr.is_null() {
        unsafe { error_corr.write((carry - (half_us << LPCYCLE_FRACT)) as u32) };
    }
    half_us as u32
}

#[ram]
unsafe extern "C" fn btdm_hus_2_lpcycles(half_us: u32) -> u32 {
    (((u64::from(half_us) << LPCYCLE_FRACT) / LPCYCLE_US) >> 1) as u32
}

#[ram]
unsafe extern "C" fn btdm_sleep_check_duration(half_slots: i32) -> i32 {
    let half_slots = half_slots as *mut i32;
    unsafe {
        if half_slots.read() < MIN_SLEEP_HALF_SLOTS {
            return 0;
        }
        half_slots.write(half_slots.read() - WAKE_UP_DELAY_HALF_SLOTS);
    }
    1
}

unsafe extern "C" fn btdm_sleep_enter_phase1(_lpcycles: i32) {}

#[cfg(esp32s3)]
mod modem_sleep {
    use portable_atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

    const SIGNAL_WAKE_UP: i32 = 0;
    const SOURCE_HCI: usize = 0;

    const WAKE_TIMEOUT_US: u32 = 100_000;

    static PHY_ON: AtomicBool = AtomicBool::new(true);
    pub static WAKE_TIMEOUTS: AtomicU32 = AtomicU32::new(0);
    static AWAKE: AtomicUsize = AtomicUsize::new(0);
    pub static SLEEPS: AtomicU32 = AtomicU32::new(0);

    unsafe extern "C" {
        fn btdm_controller_enable_sleep(enable: bool);
        fn btdm_power_state_active() -> bool;
        fn btdm_wakeup_request();
        fn btdm_in_wakeup_requesting_set(requesting: bool);
        fn btdm_sleep_clock_sync() -> bool;
        fn btdm_vnd_offload_task_register(
            signal: i32,
            handler: unsafe extern "C" fn(usize),
        ) -> i32;
        fn r_btdm_vnd_offload_post(signal: i32, parameter: usize) -> i32;
    }

    pub fn enable() {
        let awake = unsafe { crate::common_adapter::semphr_create(1, 0) };
        AWAKE.store(awake as usize, Ordering::Release);
        unsafe {
            btdm_vnd_offload_task_register(SIGNAL_WAKE_UP, wake_up);
            btdm_controller_enable_sleep(true);
        }
    }

    unsafe extern "C" fn wake_up(source: usize) {
        if source == SOURCE_HCI {
            unsafe {
                btdm_wakeup_request();
                crate::common_adapter::semphr_give(AWAKE.load(Ordering::Acquire) as *mut _);
            }
        }
    }

    pub fn request_wake_up() {
        unsafe {
            btdm_in_wakeup_requesting_set(true);
            if !btdm_power_state_active() {
                let awake = AWAKE.load(Ordering::Acquire) as *mut _;
                while crate::common_adapter::semphr_take(awake, 0) == 1 {}
                r_btdm_vnd_offload_post(SIGNAL_WAKE_UP, SOURCE_HCI);
                if crate::common_adapter::semphr_take(awake, WAKE_TIMEOUT_US) != 1 {
                    WAKE_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    pub fn allow_sleep() {
        unsafe { btdm_in_wakeup_requesting_set(false) };
    }

    pub fn set_enabled(enabled: bool) {
        if enabled {
            unsafe { btdm_controller_enable_sleep(true) };
        } else {
            request_wake_up();
            unsafe { btdm_controller_enable_sleep(false) };
            allow_sleep();
        }
    }

    pub fn enter() {
        if PHY_ON.swap(false, Ordering::AcqRel) {
            SLEEPS.fetch_add(1, Ordering::Relaxed);
            unsafe { crate::common_adapter::chip_specific::phy_disable() };
        }
    }

    pub fn exit() {
        if !PHY_ON.swap(true, Ordering::AcqRel) {
            unsafe { crate::common_adapter::chip_specific::phy_enable() };
        }
        while unsafe { btdm_sleep_clock_sync() } {}
    }
}

#[cfg(esp32s3)]
pub fn modem_sleep_stats() -> [u32; 3] {
    [
        modem_sleep::SLEEPS.load(Ordering::Relaxed),
        modem_sleep::WAKE_TIMEOUTS.load(Ordering::Relaxed),
        HCI_SEND_TIMEOUTS.load(Ordering::Relaxed),
    ]
}

#[cfg(esp32s3)]
pub fn set_sleep_allowed(allowed: bool) {
    modem_sleep::set_enabled(allowed);
}

#[cfg(esp32s3)]
pub fn hold_awake(hold: bool) {
    if hold {
        modem_sleep::request_wake_up();
    } else {
        modem_sleep::allow_sleep();
    }
}

unsafe extern "C" fn btdm_sleep_enter_phase2() {
    #[cfg(esp32s3)]
    modem_sleep::enter();
}

unsafe extern "C" fn btdm_sleep_exit_phase1() {}

unsafe extern "C" fn btdm_sleep_exit_phase2() {}

unsafe extern "C" fn btdm_sleep_exit_phase3() {
    #[cfg(esp32s3)]
    modem_sleep::exit();
}

unsafe extern "C" fn coex_schm_status_bit_set(_typ: i32, status: i32) {
    trace!("coex_schm_status_bit_set {} {}", _typ, status);
    #[cfg(coex)]
    unsafe {
        crate::binary::include::coex_schm_status_bit_set(_typ as u32, status as u32)
    };
}

unsafe extern "C" fn coex_schm_status_bit_clear(_typ: i32, status: i32) {
    trace!("coex_schm_status_bit_clear {} {}", _typ, status);
    #[cfg(coex)]
    unsafe {
        crate::binary::include::coex_schm_status_bit_clear(_typ as u32, status as u32)
    };
}

#[ram]
unsafe extern "C" fn read_efuse_mac(mac: *const ()) -> i32 {
    unsafe { crate::common_adapter::read_mac(mac as *mut _, 2) }
}

#[cfg(esp32)]
unsafe extern "C" fn set_isr13(n: i32, handler: unsafe extern "C" fn(), arg: *const ()) -> i32 {
    unsafe { ble_os_adapter_chip_specific::set_isr(n, handler, arg) }
}

#[cfg(esp32)]
unsafe extern "C" fn interrupt_l3_disable() {
    // info!("unimplemented interrupt_l3_disable");
}

#[cfg(esp32)]
unsafe extern "C" fn interrupt_l3_restore() {
    //  info!("unimplemented interrupt_l3_restore");
}

#[cfg(esp32)]
unsafe extern "C" fn custom_queue_create(
    _len: u32,
    _item_size: u32,
) -> *mut crate::binary::c_types::c_void {
    todo!();
}

unsafe extern "Rust" {
    fn espcrypt_ble_step(step: u8);
}

pub(crate) fn ble_init() {
    unsafe {
        espcrypt_ble_step(1);
        (*addr_of_mut!(HCI_OUT_COLLECTOR)).write(HciOutCollector::new());
        // turn on logging
        #[allow(static_mut_refs)]
        #[cfg(feature = "sys-logs")]
        {
            extern "C" {
                static mut g_bt_plf_log_level: u32;
            }

            debug!("g_bt_plf_log_level = {}", g_bt_plf_log_level);
            g_bt_plf_log_level = 10;
        }

        // esp32_bt_controller_init
        ble_os_adapter_chip_specific::btdm_controller_mem_init();
        espcrypt_ble_step(2);

        let mut cfg = ble_os_adapter_chip_specific::create_ble_config();

        let res = btdm_osi_funcs_register(addr_of!(G_OSI_FUNCS));
        if res != 0 {
            panic!("btdm_osi_funcs_register returned {}", res);
        }
        espcrypt_ble_step(3);

        #[cfg(coex)]
        {
            let res = crate::wifi::coex_init();
            if res != 0 {
                panic!("got error");
            }
        }

        let version = btdm_controller_get_compile_version();
        let version_str = str_from_c(version);
        debug!("BT controller compile version {}", version_str);

        ble_os_adapter_chip_specific::bt_periph_module_enable();

        ble_os_adapter_chip_specific::disable_sleep_mode();
        espcrypt_ble_step(4);

        // As ESP-IDF's esp_bt_controller_init does on ESP32-C3/S3 (esp-wifi
        // skipped these): power up the Bluetooth domain, and give the
        // controller its low-power clock (main XTAL, 2 us per cycle).
        #[cfg(any(esp32c3, esp32s3))]
        {
            unsafe extern "C" {
                fn btdm_lpclk_select_src(sel: u32) -> bool;
                fn btdm_lpclk_set_div(div: u32) -> bool;
            }
            let rtc_cntl = &*crate::hal::peripherals::LPWR::ptr();
            rtc_cntl.dig_pwc().modify(|_, w| w.bt_force_pu().set_bit());
            rtc_cntl.dig_iso().modify(|_, w| w.bt_force_iso().clear_bit());
            const BTDM_LPCLK_SEL_XTAL: u32 = 0;
            btdm_lpclk_select_src(BTDM_LPCLK_SEL_XTAL);
            btdm_lpclk_set_div(40 * 2 - 1);
        }

        #[cfg(any(esp32c3, esp32s3))]
        let res = btdm_controller_init(&mut cfg as *mut esp_bt_controller_config_t);

        #[cfg(esp32)]
        let res = btdm_controller_init(
            (1 << 3) | (1 << 4),
            &mut cfg as *mut esp_bt_controller_config_t,
        ); // see btdm_config_mask_load for mask

        if res != 0 {
            panic!("btdm_controller_init returned {}", res);
        }

        debug!("The btdm_controller_init was initialized");
        espcrypt_ble_step(5);

        #[cfg(coex)]
        crate::binary::include::coex_enable();

        crate::common_adapter::chip_specific::phy_enable();
        espcrypt_ble_step(6);

        // ESP-IDF's esp_phy_enable initializes the Bluetooth baseband on
        // ESP32-C3/S3 before the controller starts (esp-wifi only did this for
        // the NPL chips). Without it btdm_controller_enable never returned.
        #[cfg(any(esp32c3, esp32s3))]
        {
            unsafe extern "C" {
                fn bt_bb_v2_init_cmplx(print_version: u8);
            }
            bt_bb_v2_init_cmplx(1);
        }

        #[cfg(esp32)]
        {
            unsafe extern "C" {
                fn btdm_rf_bb_init_phase2();
            }

            btdm_rf_bb_init_phase2();
            coex_bt_high_prio();
        }

        #[cfg(coex)]
        coex_enable();

        #[cfg(esp32s3)]
        modem_sleep::enable();

        btdm_controller_enable(esp_bt_mode_t_ESP_BT_MODE_BLE);
        espcrypt_ble_step(7);

        API_vhci_host_register_callback(&VHCI_HOST_CALLBACK);
        espcrypt_ble_step(8);
    }
}

pub(crate) fn ble_deinit() {
    unsafe extern "C" {
        fn btdm_controller_deinit();
    }

    unsafe {
        btdm_controller_deinit();
        crate::common_adapter::chip_specific::phy_disable();
    }
}

pub fn send_hci(data: &[u8]) {
    let hci_out = unsafe { (*addr_of_mut!(HCI_OUT_COLLECTOR)).assume_init_mut() };
    hci_out.push(data);

    if hci_out.is_ready() {
        let packet = hci_out.packet();

        unsafe {
            let waiting = crate::time::systimer_count();
            loop {
                let can_send = API_vhci_host_check_send_available();

                if !can_send {
                    trace!("can_send is false");
                    if crate::time::elapsed_time_since(waiting) > SEND_TIMEOUT_US {
                        HCI_SEND_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    crate::preempt::yield_task();
                    continue;
                }

                PACKET_SENT.store(false, Ordering::Relaxed);

                #[cfg(all(esp32, coex))]
                ble_os_adapter_chip_specific::async_wakeup_request(
                    ble_os_adapter_chip_specific::BTDM_ASYNC_WAKEUP_REQ_HCI,
                );

                #[cfg(esp32s3)]
                modem_sleep::request_wake_up();

                API_vhci_host_send_packet(packet.as_ptr(), packet.len() as u16);

                #[cfg(esp32s3)]
                modem_sleep::allow_sleep();

                #[cfg(all(esp32, coex))]
                ble_os_adapter_chip_specific::async_wakeup_request_end(
                    ble_os_adapter_chip_specific::BTDM_ASYNC_WAKEUP_REQ_HCI,
                );

                trace!("sent vhci host packet");

                super::dump_packet_info(packet);

                break;
            }

            // make sure the packet buffer doesn't get touched until sent
            let start = crate::time::systimer_count();
            while !PACKET_SENT.load(Ordering::Relaxed) {
                if crate::time::elapsed_time_since(start) > SEND_TIMEOUT_US {
                    HCI_SEND_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
                    PACKET_SENT.store(true, Ordering::Relaxed);
                    break;
                }
                crate::preempt::yield_task();
            }
        }

        hci_out.reset();
    }
}
