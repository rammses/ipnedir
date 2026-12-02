use std::{
    collections::BTreeMap,
    ffi::{c_char, c_long, c_uchar, c_ulong, c_void},
};

use crate::presentation::Group;

type Object = *const c_void;

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCNetworkInterfaceCopyAll() -> Object;
    fn SCNetworkInterfaceGetTypeID() -> c_ulong;
    fn SCNetworkInterfaceGetBSDName(interface: Object) -> Object;
    fn SCNetworkInterfaceGetInterfaceType(interface: Object) -> Object;
    static kSCNetworkInterfaceTypeIEEE80211: Object;
    static kSCNetworkInterfaceTypeEthernet: Object;
    static kSCNetworkInterfaceType6to4: Object;
    static kSCNetworkInterfaceTypeIPSec: Object;
    static kSCNetworkInterfaceTypeL2TP: Object;
    static kSCNetworkInterfaceTypePPTP: Object;
    static kSCNetworkInterfaceTypeBond: Object;
    static kSCNetworkInterfaceTypeVLAN: Object;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFGetTypeID(value: Object) -> c_ulong;
    fn CFArrayGetTypeID() -> c_ulong;
    fn CFArrayGetCount(array: Object) -> c_long;
    fn CFArrayGetValueAtIndex(array: Object, index: c_long) -> Object;
    fn CFStringGetTypeID() -> c_ulong;
    fn CFStringGetLength(string: Object) -> c_long;
    fn CFStringGetMaximumSizeForEncoding(length: c_long, encoding: u32) -> c_long;
    fn CFStringGetCString(
        string: Object,
        buffer: *mut c_char,
        capacity: c_long,
        encoding: u32,
    ) -> c_uchar;
    fn CFEqual(first: Object, second: Object) -> c_uchar;
    fn CFRelease(value: Object);
}

struct Interfaces(Object);

impl Drop for Interfaces {
    fn drop(&mut self) {
        // SAFETY: the non-null CopyAll result has one retained reference.
        unsafe { CFRelease(self.0) };
    }
}

pub(super) fn enumerate() -> BTreeMap<Vec<u8>, Option<Group>> {
    let mut result = BTreeMap::new();
    // SAFETY: CopyAll takes no arguments and transfers ownership of a CF object.
    let array = unsafe { SCNetworkInterfaceCopyAll() };
    if array.is_null() {
        return result;
    }
    let array = Interfaces(array);
    // SAFETY: the array and its borrowed elements stay alive until the guard drops.
    unsafe {
        if CFGetTypeID(array.0) != CFArrayGetTypeID() {
            return result;
        }
        let count = CFArrayGetCount(array.0);
        if !(0..=4096).contains(&count) {
            return result;
        }
        for index in 0..count {
            let interface = CFArrayGetValueAtIndex(array.0, index);
            if interface.is_null() || CFGetTypeID(interface) != SCNetworkInterfaceGetTypeID() {
                continue;
            }
            let Some(name) = copy_name(SCNetworkInterfaceGetBSDName(interface)) else {
                continue;
            };
            let kind = SCNetworkInterfaceGetInterfaceType(interface);
            if kind.is_null() || CFGetTypeID(kind) != CFStringGetTypeID() {
                continue;
            }
            let supported = [
                (kSCNetworkInterfaceTypeIEEE80211, Group::Wireless),
                (kSCNetworkInterfaceTypeEthernet, Group::Ethernet),
                (kSCNetworkInterfaceType6to4, Group::Tunnel),
                (kSCNetworkInterfaceTypeIPSec, Group::Tunnel),
                (kSCNetworkInterfaceTypeL2TP, Group::Tunnel),
                (kSCNetworkInterfaceTypePPTP, Group::Tunnel),
                (kSCNetworkInterfaceTypeBond, Group::Virtual),
                (kSCNetworkInterfaceTypeVLAN, Group::Virtual),
            ];
            let group = supported
                .into_iter()
                .find(|(value, _)| !value.is_null() && CFEqual(kind, *value) != 0)
                .map_or(Group::Unknown, |(_, group)| group);
            result
                .entry(name)
                .and_modify(|old| {
                    if *old != Some(group) {
                        *old = None;
                    }
                })
                .or_insert(Some(group));
        }
    }
    result
}

// The caller holds the owning array while copying this borrowed string.
unsafe fn copy_name(string: Object) -> Option<Vec<u8>> {
    const UTF8: u32 = 0x0800_0100;
    // SAFETY: a non-null input is a live CF object from the typed interface getter.
    unsafe {
        if string.is_null() || CFGetTypeID(string) != CFStringGetTypeID() {
            return None;
        }
        let length = CFStringGetLength(string);
        if !(1..16).contains(&length)
            || !(0..64).contains(&CFStringGetMaximumSizeForEncoding(length, UTF8))
        {
            return None;
        }
        let mut bytes = [0_u8; 64];
        if CFStringGetCString(string, bytes.as_mut_ptr().cast(), 64, UTF8) == 0 {
            return None;
        }
        let end = bytes.iter().position(|b| *b == 0)?;
        let name = std::str::from_utf8(&bytes[..end]).ok()?;
        (end < 16 && name.encode_utf16().count() == length as usize)
            .then(|| name.as_bytes().to_vec())
    }
}
