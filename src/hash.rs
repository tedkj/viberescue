//! SHA-256 through Windows' CNG (as VibeVerify): the pseudo algorithm handle needs no provider
//! to be opened, and CNG allocates the hash object itself.

pub struct Sha256 {
    h: windows_sys::Win32::Security::Cryptography::BCRYPT_HASH_HANDLE,
}

// SAFETY: a CNG hash object is used by one thread at a time (the value moves, it is not shared).
unsafe impl Send for Sha256 {}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Sha256 {
        use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptCreateHash};
        let mut h = std::ptr::null_mut();
        // SAFETY: the pseudo handle; CNG allocates the object.
        let st = unsafe { BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &mut h, std::ptr::null_mut(), 0, std::ptr::null(), 0, 0) };
        assert!(st >= 0 && !h.is_null(), "CNG could not create a SHA-256 hash ({st:#x})");
        Sha256 { h }
    }

    pub fn update(&mut self, data: &[u8]) {
        use windows_sys::Win32::Security::Cryptography::BCryptHashData;
        for chunk in data.chunks(1 << 30) {
            // SAFETY: a slice and its length.
            let st = unsafe { BCryptHashData(self.h, chunk.as_ptr(), chunk.len() as u32, 0) };
            assert!(st >= 0, "CNG hashing failed ({st:#x})");
        }
    }

    pub fn finish(self) -> [u8; 32] {
        use windows_sys::Win32::Security::Cryptography::BCryptFinishHash;
        let mut out = [0u8; 32];
        // SAFETY: a 32-byte buffer for a SHA-256.
        let st = unsafe { BCryptFinishHash(self.h, out.as_mut_ptr(), 32, 0) };
        assert!(st >= 0, "CNG could not finish the hash ({st:#x})");
        out
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        // SAFETY: created in `new`, destroyed once.
        unsafe { windows_sys::Win32::Security::Cryptography::BCryptDestroyHash(self.h) };
    }
}

/// The SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finish()
}
