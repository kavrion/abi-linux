//! Thin re-export of the neutral tick calibration and deadline service.

#[allow(unused_imports)]
pub(crate) use crate::kernel_services::timer::{
    calibrate_nanos_per_tick, calibrated_nanos_per_tick, tick_deadline_for,
};
