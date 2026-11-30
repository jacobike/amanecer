// SPDX-License-Identifier: GPL-3.0-or-later
#![deny(unsafe_op_in_unsafe_fn)]

use std::{
    ffi::{c_char, c_int, CStr, CString},
    panic::catch_unwind,
    ptr,
};

/// Run one operation and return its JSON response.
///
/// # Safety
/// The request must point to a readable NUL-terminated string. The response
/// pointer must be writable and cannot overlap the request. Free any returned
/// response using `amanecer_free`.
#[no_mangle]
pub unsafe extern "C" fn amanecer_call(
    request: *const c_char,
    response: *mut *mut c_char,
) -> c_int {
    if response.is_null() {
        return 2;
    }
    // SAFETY: the caller provides writable response storage.
    unsafe { response.write(ptr::null_mut()) };
    if request.is_null() {
        return 2;
    }
    let outcome = catch_unwind(|| {
        // SAFETY: the caller provides a readable NUL-terminated request.
        let request = unsafe { CStr::from_ptr(request) };
        let (code, answer) = match request.to_str() {
            Ok(text) => amanecer_ops::call_json(text),
            Err(_) => (2, amanecer_ops::invalid_request("request must be UTF-8")),
        };
        CString::new(answer).map(|answer| (code, answer.into_raw()))
    });
    match outcome {
        Ok(Ok((code, answer))) => {
            // SAFETY: the caller provided writable storage and the CString transfers ownership.
            unsafe { response.write(answer) };
            c_int::from(code)
        }
        _ => 1,
    }
}

/// Release an owned response.
///
/// # Safety
/// A non-null response must have come from `amanecer_call` and must not have
/// been freed or modified.
#[no_mangle]
pub unsafe extern "C" fn amanecer_free(response: *mut c_char) {
    if !response.is_null() {
        // SAFETY: the caller transfers ownership of the CString allocated above.
        drop(unsafe { CString::from_raw(response) });
    }
}

#[no_mangle]
pub extern "C" fn amanecer_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_returns_owned_string() {
        let mut response = ptr::null_mut();
        // SAFETY: the C string is terminated, response is writable, and the test frees it once.
        unsafe {
            assert_eq!(amanecer_call(c"{}".as_ptr(), &mut response), 2);
            assert!(CStr::from_ptr(response)
                .to_str()
                .unwrap()
                .contains("missing field"));
            amanecer_free(response);
        }
    }
}
