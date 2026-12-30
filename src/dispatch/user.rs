//! Compatibility wrappers over `crate::kernel_services::user_mem` returning `Errno`.

use alloc::string::String;
use alloc::vec::Vec;
use core::result::Result;

use abi_linux::Errno;
use kavrion_abi::KvError;

pub(crate) fn read_user<T: Copy>(ptr: u64) -> Result<T, Errno> {
    crate::kernel_services::user_mem::read_user::<T>(ptr).map_err(Errno::from)
}

pub(crate) fn write_user<T: Copy>(ptr: u64, value: T) -> i64 {
    match crate::kernel_services::user_mem::write_user(ptr, value) {
        Ok(()) => 0,
        Err(error) => Errno::from(error).as_i64(),
    }
}

pub(crate) fn write_user_u64(ptr: u64, value: u64) -> i64 {
    match crate::kernel_services::user_mem::write_user_u64(ptr, value) {
        Ok(()) => 0,
        Err(error) => Errno::from(error).as_i64(),
    }
}

pub(crate) fn user_cstr(ptr: u64, max: usize) -> Result<String, Errno> {
    crate::kernel_services::user_mem::user_cstr(ptr, max).map_err(Errno::from)
}

pub(crate) fn user_string_array(ptr: u64, max: usize) -> Result<Vec<String>, Errno> {
    crate::kernel_services::user_mem::user_string_array(ptr, max).map_err(Errno::from)
}

#[allow(dead_code)]
pub(crate) fn exec_string_error(error: Errno) -> Errno {
    Errno::from(crate::kernel_services::user_mem::exec_string_error(
        KvError::from(error),
    ))
}

#[allow(dead_code)]
pub(crate) fn read_string_array(
    max: usize,
    mut next: impl FnMut() -> Result<Option<u64>, Errno>,
    mut decode: impl FnMut(u64) -> Result<String, Errno>,
) -> Result<Vec<String>, Errno> {
    crate::kernel_services::user_mem::read_string_array(
        max,
        || next().map_err(KvError::from),
        |raw| decode(raw).map_err(KvError::from),
    )
    .map_err(Errno::from)
}

pub(crate) fn read_user_u64(ptr: u64) -> Result<u64, Errno> {
    crate::kernel_services::user_mem::read_user_u64(ptr).map_err(Errno::from)
}

pub(crate) fn user_slice(
    ptr: u64,
    len: usize,
) -> Option<crate::kernel_services::user_mem::UserRead> {
    crate::kernel_services::user_mem::user_slice(ptr, len)
}

#[allow(dead_code)]
pub(crate) fn user_slice_for(
    root: kernel_core::mem::Frame,
    ptr: u64,
    len: usize,
) -> Option<crate::kernel_services::user_mem::UserRead> {
    crate::kernel_services::user_mem::user_slice_for(root, ptr, len)
}

pub(crate) fn user_slice_mut(
    ptr: u64,
    len: usize,
) -> Option<crate::kernel_services::user_mem::UserWrite> {
    crate::kernel_services::user_mem::user_slice_mut(ptr, len)
}

#[allow(dead_code)]
pub(crate) fn user_slice_mut_for(
    root: kernel_core::mem::Frame,
    ptr: u64,
    len: usize,
) -> Option<crate::kernel_services::user_mem::UserWrite> {
    crate::kernel_services::user_mem::user_slice_mut_for(root, ptr, len)
}

pub(crate) fn validate_user_write(ptr: u64, len: usize) -> bool {
    crate::kernel_services::user_mem::validate_user_write(ptr, len)
}

#[allow(dead_code)]
pub(crate) fn validate_user_write_for(root: kernel_core::mem::Frame, ptr: u64, len: usize) -> bool {
    crate::kernel_services::user_mem::validate_user_write_for(root, ptr, len)
}
