//! KMS property, property-blob and legacy property-set ioctl handlers.

use alloc::vec;
use alloc::vec::Vec;

use super::convert::*;
use super::uapi::*;
use crate::kernel_services::gfx_api::drm::ObjectType;
use kernel_core::{KernelError, KernelResult};

use crate::kernel_services::drm::props::property;

use super::user::{
    UserCopy, copy_out_u32_array, copy_out_u64_array, read_arg, read_bytes, read_u32_array,
    read_u64_array, write_arg,
};
use crate::kernel_services::drm::file::DrmFile;
use crate::kernel_services::drm::kernel_error;

/// Maximum property blob size accepted from userland (64 KiB).
const MAX_BLOB_BYTES: usize = 64 * 1024;

pub fn get_property<U: UserCopy>(arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeGetProperty>(user, arg)?;
    let def = property(request.prop_id).ok_or(KernelError::NotFound)?;
    request.flags = property_flags_to_uapi(def.flags).ok_or(KernelError::InvalidArgument)?;
    request.name = [0u8; DRM_PROP_NAME_LEN];
    let name = property_name_to_uapi(def.kind).as_bytes();
    let name_copy = name.len().min(DRM_PROP_NAME_LEN - 1);
    request.name[..name_copy].copy_from_slice(&name[..name_copy]);
    let values: Vec<u64> = if let Some(kind) = def.object_type {
        vec![u64::from(
            object_type_to_uapi(kind).ok_or(KernelError::InvalidArgument)?,
        )]
    } else {
        def.values.to_vec()
    };
    let values_capacity = usize::try_from(request.count_values)
        .unwrap_or(values.len())
        .min(values.len());
    let enums_capacity = usize::try_from(request.count_enum_blobs)
        .unwrap_or(def.enums.len())
        .min(def.enums.len());
    if request.values_ptr != 0 && values_capacity > 0 {
        copy_out_u64_array(
            user,
            request.values_ptr,
            values_capacity,
            &values[..values_capacity],
        )?;
    }
    if request.enum_blob_ptr != 0 && enums_capacity > 0 {
        let stride = core::mem::size_of::<DrmModePropertyEnum>();
        let mut bytes = vec![0u8; enums_capacity * stride];
        for (index, entry) in def.enums.iter().take(enums_capacity).enumerate() {
            let mut record = [0u8; core::mem::size_of::<DrmModePropertyEnum>()];
            record[..8].copy_from_slice(&entry.value.to_le_bytes());
            let name = property_enum_name_to_uapi(entry.name).as_bytes();
            let copy = name.len().min(DRM_PROP_NAME_LEN - 1);
            record[8..8 + copy].copy_from_slice(&name[..copy]);
            let offset = index * stride;
            bytes[offset..offset + stride].copy_from_slice(&record);
        }
        user.copy_out(request.enum_blob_ptr, &bytes)?;
    }
    request.count_values = values.len() as u32;
    request.count_enum_blobs = def.enums.len() as u32;
    write_arg(user, arg, request)
}

pub fn get_property_blob<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeGetBlob>(user, arg)?;
    let blob = file.get_blob(request.blob_id).map_err(kernel_error)?;
    let data = encode_blob(&blob).ok_or(KernelError::InvalidArgument)?;
    let len = data.len();
    let capacity = usize::try_from(request.length).unwrap_or(0);
    request.length = len as u32;
    if len > u32::MAX as usize {
        return Err(KernelError::InvalidArgument);
    }
    if request.data != 0 && capacity > 0 {
        if capacity < len {
            let _ = write_arg(user, arg, request);
            return Err(KernelError::InvalidArgument);
        }
        user.copy_out(request.data, &data)?;
    }
    write_arg(user, arg, request)
}

pub fn create_property_blob<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeCreateBlob>(user, arg)?;
    let length = usize::try_from(request.length).map_err(|_| KernelError::InvalidArgument)?;
    if length > MAX_BLOB_BYTES {
        return Err(KernelError::InvalidArgument);
    }
    if length > 0 && request.data == 0 {
        return Err(KernelError::Fault);
    }
    let data = read_bytes(user, request.data, length)?;
    request.blob_id = file.create_blob(data).map_err(kernel_error)?;
    write_arg(user, arg, request)
}

pub fn destroy_property_blob<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeDestroyBlob>(user, arg)?;
    file.destroy_blob(request.blob_id).map_err(kernel_error)?;
    Ok(0)
}

pub fn object_get_properties<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let mut request = read_arg::<U, DrmModeObjGetProperties>(user, arg)?;
    let obj_type = object_type_from_uapi(request.obj_type).ok_or(KernelError::InvalidArgument)?;
    let props = file
        .object_properties(request.obj_id, obj_type)
        .map_err(kernel_error)?;
    let capacity = request.count_props as usize;
    let prop_ids: Vec<u32> = props.iter().map(|(id, _)| *id).collect();
    let prop_values: Vec<u64> = props.iter().map(|(_, value)| *value).collect();
    copy_out_u32_array(user, request.props_ptr, capacity, &prop_ids)?;
    copy_out_u64_array(user, request.prop_values_ptr, capacity, &prop_values)?;
    request.count_props = props.len() as u32;
    write_arg(user, arg, request)
}

pub fn object_set_property<U: UserCopy>(
    file: &DrmFile,
    arg: u64,
    user: &mut U,
) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeObjSetProperty>(user, arg)?;
    if request.pad != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let obj_type = object_type_from_uapi(request.obj_type).ok_or(KernelError::InvalidArgument)?;
    file.set_object_property(request.obj_id, obj_type, request.prop_id, request.value)
        .map_err(kernel_error)?;
    Ok(0)
}

pub fn set_property<U: UserCopy>(file: &DrmFile, arg: u64, user: &mut U) -> KernelResult<i64> {
    let request = read_arg::<U, DrmModeConnectorSetProperty>(user, arg)?;
    file.set_object_property(
        request.connector_id,
        ObjectType::Connector,
        request.prop_id,
        request.value,
    )
    .map_err(kernel_error)?;
    Ok(0)
}

/// Read a u64 array with a bounded count (used by atomic parsing module).
pub fn read_value_array<U: UserCopy>(
    user: &mut U,
    ptr: u64,
    count: usize,
    max: usize,
) -> KernelResult<Vec<u64>> {
    read_u64_array(user, ptr, count, max)
}

/// Read a u32 array with a bounded count.
pub fn read_id_array<U: UserCopy>(
    user: &mut U,
    ptr: u64,
    count: usize,
    max: usize,
) -> KernelResult<Vec<u32>> {
    read_u32_array(user, ptr, count, max)
}
