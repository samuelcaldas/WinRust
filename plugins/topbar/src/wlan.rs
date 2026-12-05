//! Dynamic loader for `wlanapi.dll` so `topbar.exe` runs cleanly on Windows Server Core where WLAN is absent.
use std::{ffi::c_void, sync::OnceLock};
use windows_sys::{
    Win32::{
        Foundation::{FreeLibrary, HANDLE},
        System::LibraryLoader::{GetProcAddress, LoadLibraryW},
    },
    core::GUID,
};

pub use windows_sys::Win32::NetworkManagement::WiFi::{
    WLAN_AVAILABLE_NETWORK_LIST, WLAN_CONNECTION_ATTRIBUTES, WLAN_CONNECTION_PARAMETERS,
    WLAN_INTERFACE_INFO_LIST, WLAN_PHY_RADIO_STATE, dot11_BSS_type_any, dot11_radio_state_off,
    dot11_radio_state_on, wlan_connection_mode_profile, wlan_interface_state_connected,
    wlan_intf_opcode_current_connection, wlan_intf_opcode_radio_state,
};

pub struct WlanApi {
    pub open_handle: unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut HANDLE) -> u32,
    pub close_handle: unsafe extern "system" fn(HANDLE, *const c_void) -> u32,
    pub enum_interfaces: unsafe extern "system" fn(HANDLE, *const c_void, *mut *mut WLAN_INTERFACE_INFO_LIST) -> u32,
    pub query_interface: unsafe extern "system" fn(HANDLE, *const GUID, i32, *const c_void, *mut u32, *mut *mut c_void, *mut i32) -> u32,
    pub free_memory: unsafe extern "system" fn(*const c_void),
    pub get_available_network_list: unsafe extern "system" fn(HANDLE, *const GUID, u32, *const c_void, *mut *mut WLAN_AVAILABLE_NETWORK_LIST) -> u32,
    pub scan: unsafe extern "system" fn(HANDLE, *const GUID, *const c_void, *const c_void, *const c_void) -> u32,
    pub delete_profile: unsafe extern "system" fn(HANDLE, *const GUID, *const u16, *const c_void) -> u32,
    pub connect: unsafe extern "system" fn(HANDLE, *const GUID, *const WLAN_CONNECTION_PARAMETERS, *const c_void) -> u32,
    pub set_profile: unsafe extern "system" fn(HANDLE, *const GUID, u32, *const u16, *const u16, i32, *const c_void, *mut u32) -> u32,
    pub set_interface: unsafe extern "system" fn(HANDLE, *const GUID, i32, u32, *const c_void, *const c_void) -> u32,
    pub disconnect: unsafe extern "system" fn(HANDLE, *const GUID, *const c_void) -> u32,
}

unsafe fn proc<T>(m: windows_sys::Win32::Foundation::HMODULE, name: &core::ffi::CStr) -> Option<T> {
    let p = unsafe { GetProcAddress(m, name.as_ptr().cast()) }?;
    Some(unsafe { std::mem::transmute_copy(&p) })
}

impl WlanApi {
    unsafe fn load() -> Option<Self> {
        let dll: Vec<u16> = "wlanapi.dll\0".encode_utf16().collect();
        let m = unsafe { LoadLibraryW(dll.as_ptr()) };
        if m.is_null() {
            return None;
        }
        let loaded = (|| -> Option<Self> {
            Some(Self {
                open_handle: unsafe { proc(m, c"WlanOpenHandle") }?,
                close_handle: unsafe { proc(m, c"WlanCloseHandle") }?,
                enum_interfaces: unsafe { proc(m, c"WlanEnumInterfaces") }?,
                query_interface: unsafe { proc(m, c"WlanQueryInterface") }?,
                free_memory: unsafe { proc(m, c"WlanFreeMemory") }?,
                get_available_network_list: unsafe { proc(m, c"WlanGetAvailableNetworkList") }?,
                scan: unsafe { proc(m, c"WlanScan") }?,
                delete_profile: unsafe { proc(m, c"WlanDeleteProfile") }?,
                connect: unsafe { proc(m, c"WlanConnect") }?,
                set_profile: unsafe { proc(m, c"WlanSetProfile") }?,
                set_interface: unsafe { proc(m, c"WlanSetInterface") }?,
                disconnect: unsafe { proc(m, c"WlanDisconnect") }?,
            })
        })();
        if loaded.is_none() {
            unsafe { FreeLibrary(m) };
        }
        loaded
    }
}

static API: OnceLock<Option<WlanApi>> = OnceLock::new();

pub fn api() -> Option<&'static WlanApi> {
    API.get_or_init(|| unsafe { WlanApi::load() }).as_ref()
}
