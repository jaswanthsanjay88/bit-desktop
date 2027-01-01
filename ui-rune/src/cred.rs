//! Windows Credential Manager storage for the BIT Desktop provider API key.
//!
//! Uses `advapi32` generic credentials (`CRED_TYPE_GENERIC = 1`,
//! `CRED_PERSIST_LOCAL_MACHINE = 2`). The API key is never written to disk files,
//! logs, command-line arguments, or the UI bundle.

#[cfg(windows)]
mod win_cred {
    use std::ffi::c_void;

    const CRED_TYPE_GENERIC: u32 = 1;
    const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
    const ERROR_NOT_FOUND: i32 = 1168;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct CredentialW {
        flags: u32,
        cred_type: u32,
        target_name: *mut u16,
        comment: *mut u16,
        last_written: FileTime,
        credential_blob_size: u32,
        credential_blob: *mut u8,
        persist: u32,
        attribute_count: u32,
        attributes: *mut c_void,
        target_alias: *mut u16,
        user_name: *mut u16,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
        fn CredReadW(
            target_name: *const u16,
            cred_type: u32,
            flags: u32,
            credential: *mut *mut CredentialW,
        ) -> i32;
        fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
        fn CredFree(buffer: *mut c_void);
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn save_secret(target: &str, secret: &str) -> Result<(), String> {
        let mut target_w = to_wide_nul(target);
        let mut user_w = to_wide_nul("api_key");
        let mut blob = secret.as_bytes().to_vec();
        let cred = CredentialW {
            flags: 0,
            cred_type: CRED_TYPE_GENERIC,
            target_name: target_w.as_mut_ptr(),
            comment: std::ptr::null_mut(),
            last_written: FileTime::default(),
            credential_blob_size: blob.len() as u32,
            credential_blob: blob.as_mut_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: std::ptr::null_mut(),
            target_alias: std::ptr::null_mut(),
            user_name: user_w.as_mut_ptr(),
        };
        let ok = unsafe { CredWriteW(&cred, 0) };
        // Wipe temporary plaintext copy in RAM before returning.
        for b in &mut blob {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        if ok == 0 {
            return Err(format!("CredWriteW failed: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    pub fn load_secret(target: &str) -> Result<Option<String>, String> {
        let target_w = to_wide_nul(target);
        let mut out_ptr: *mut CredentialW = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut out_ptr) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND) {
                return Ok(None);
            }
            return Err(format!("CredReadW failed: {err}"));
        }
        if out_ptr.is_null() {
            return Ok(None);
        }
        let result = unsafe {
            let cred = &*out_ptr;
            if cred.credential_blob.is_null() || cred.credential_blob_size == 0 {
                Ok(Some(String::new()))
            } else {
                let slice = std::slice::from_raw_parts(
                    cred.credential_blob,
                    cred.credential_blob_size as usize,
                );
                String::from_utf8(slice.to_vec())
                    .map(Some)
                    .map_err(|_| "Stored credential is not valid UTF-8".to_string())
            }
        };
        unsafe { CredFree(out_ptr.cast::<c_void>()) };
        result
    }

    pub fn delete_secret(target: &str) -> Result<(), String> {
        let target_w = to_wide_nul(target);
        let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND) {
                return Ok(());
            }
            return Err(format!("CredDeleteW failed: {err}"));
        }
        Ok(())
    }
}

pub const DEFAULT_KEY_TARGET: &str = "BITDesktop/provider_api_key";

pub fn save_api_key(key: &str) -> Result<(), String> {
    win_cred::save_secret(DEFAULT_KEY_TARGET, key)
}

pub fn load_api_key() -> Result<Option<String>, String> {
    win_cred::load_secret(DEFAULT_KEY_TARGET)
}

pub fn delete_api_key() -> Result<(), String> {
    win_cred::delete_secret(DEFAULT_KEY_TARGET)
}

#[cfg(test)]
mod tests {
    use super::win_cred::*;

    #[test]
    fn windows_credential_manager_round_trip() {
        let target = "BITDesktop/test_phase1_roundtrip";
        let _ = delete_secret(target);
        assert_eq!(load_secret(target).expect("read absent"), None);

        let dummy = "sk-test-roundtrip-0123456789";
        save_secret(target, dummy).expect("CredWriteW");
        assert_eq!(load_secret(target).expect("CredReadW").as_deref(), Some(dummy));

        delete_secret(target).expect("CredDeleteW");
        assert_eq!(load_secret(target).expect("read deleted"), None);
    }
}
