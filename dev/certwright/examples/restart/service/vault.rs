//! One local writer. The supervisor owns the file, the key and the committed boundary.
//! This exercise covers worker loss. A service that must survive losing the supervisor
//! needs an independent durable authority for its keys and current revisions.

use std::{
    fs::{self, File},
    io::{Read, Seek, Write},
    path::PathBuf,
};

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, MAX_TAG_LEN, NONCE_LEN, Nonce, RandomizedNonceKey},
    rand::fill,
};
use certwright::{AdapterError::Failed, AdapterResult};
use zeroize::Zeroizing;

use super::pipe::{self, Bytes, FRAME};

const SEALED: usize = FRAME + MAX_TAG_LEN;
const MAX_RECORDS: u32 = 512;
const MAX_BYTES: u64 = 4 * 1024 * 1024;

pub(crate) struct Vault {
    path: PathBuf,
    file: File,
    key: RandomizedNonceKey,
    count: u32,
    end: u64,
    blocked: bool,
}

impl Vault {
    pub(crate) fn provision() -> AdapterResult<Self> {
        let mut secret = Zeroizing::new([0; 32]);
        fill(&mut *secret).map_err(|_| Failed)?;
        let key = RandomizedNonceKey::new(&AES_256_GCM, &*secret).map_err(|_| Failed)?;
        let mut suffix = [0; 16];
        fill(&mut suffix).map_err(|_| Failed)?;
        let path =
            std::env::temp_dir().join(format!("certwright-{:032x}", u128::from_be_bytes(suffix)));
        let mut options = File::options();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path).map_err(|_| Failed)?;
        Ok(Self {
            path,
            file,
            key,
            count: 0,
            end: 0,
            blocked: false,
        })
    }

    fn check(&self) -> AdapterResult<()> {
        if self.blocked || self.file.metadata().map_err(|_| Failed)?.len() != self.end {
            return Err(Failed);
        }
        Ok(())
    }

    pub(crate) fn append(&mut self, expected: u32, bytes: &[u8]) -> AdapterResult<()> {
        self.check()?;
        if expected != self.count || self.count >= MAX_RECORDS || bytes.len() > FRAME {
            return Err(Failed);
        }
        let next = self.count.checked_add(1).ok_or(Failed)?;
        let mut data = Zeroizing::new(bytes.to_vec());
        // One fresh key per store, a random nonce per record, and the exact ordinal as AAD.
        let nonce = self
            .key
            .seal_in_place_append_tag(Aad::from(next.to_be_bytes()), &mut *data)
            .map_err(|_| Failed)?;
        let len = data.len().checked_add(NONCE_LEN + 4).ok_or(Failed)?;
        let end = self
            .end
            .checked_add(u64::try_from(len).map_err(|_| Failed)?)
            .filter(|&n| n <= MAX_BYTES)
            .ok_or(Failed)?;
        // An incomplete or uncertain write stops this owner. Never guess where to resume.
        self.blocked = true;
        self.file
            .seek(std::io::SeekFrom::Start(self.end))
            .map_err(|_| Failed)?;
        self.file.write_all(nonce.as_ref()).map_err(|_| Failed)?;
        pipe::write(&mut self.file, &data, SEALED)?;
        self.file.sync_all().map_err(|_| Failed)?;
        self.count = next;
        self.end = end;
        self.blocked = false;
        Ok(())
    }

    // The test supervisor survives the worker. Replace its file handle and
    // authenticate every committed row against the retained ordinal and length.
    #[cfg(test)]
    pub(crate) fn reopen(mut self) -> AdapterResult<Self> {
        self.file = File::options()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(|_| Failed)?;
        self.load()?;
        Ok(self)
    }

    pub(crate) fn load(&mut self) -> AdapterResult<Vec<Bytes>> {
        self.check()?;
        self.file.rewind().map_err(|_| Failed)?;
        let mut entries = Vec::new();
        for ordinal in 1..=self.count {
            let mut iv = [0; NONCE_LEN];
            self.file.read_exact(&mut iv).map_err(|_| Failed)?;
            let mut data = pipe::read(&mut self.file, SEALED)?;
            let plaintext = self
                .key
                .open_in_place(
                    Nonce::assume_unique_for_key(iv),
                    Aad::from(ordinal.to_be_bytes()),
                    &mut data,
                )
                .map_err(|_| Failed)?;
            entries.push(Zeroizing::new(plaintext.to_vec()));
        }
        if self.file.stream_position().map_err(|_| Failed)? != self.end {
            return Err(Failed);
        }
        Ok(entries)
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Seek, Write};

    use super::{FRAME, Vault};

    #[test]
    fn only_the_current_writer_can_advance_the_exact_file_boundary() {
        let mut vault = Vault::provision().unwrap();
        assert!(vault.append(1, b"early").is_err());
        assert!(vault.append(0, &vec![0; FRAME + 1]).is_err());
        vault.append(0, b"first").unwrap();
        let boundary = vault.end;
        let mut vault = vault.reopen().unwrap();
        assert!(vault.append(0, b"stale").is_err());
        vault.append(1, b"second").unwrap();
        let rows = vault.load().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows[0].as_slice() == b"first" && rows[1].as_slice() == b"second");
        vault.file.set_len(boundary).unwrap();
        assert!(vault.load().is_err());
        assert!(vault.append(2, b"lost").is_err());
        assert!(vault.reopen().is_err());
    }

    #[test]
    fn a_reordered_or_modified_record_cannot_supply_history() {
        let mut vault = Vault::provision().unwrap();
        vault.append(0, b"one").unwrap();
        vault.append(1, b"two").unwrap();
        vault.file.rewind().unwrap();
        let mut bytes = Vec::new();
        vault.file.read_to_end(&mut bytes).unwrap();
        let split = bytes.len() / 2;
        bytes.rotate_left(split);
        vault.file.rewind().unwrap();
        vault.file.write_all(&bytes).unwrap();
        assert!(vault.load().is_err());
        bytes.rotate_right(split);
        *bytes.last_mut().unwrap() ^= 1;
        vault.file.rewind().unwrap();
        vault.file.write_all(&bytes).unwrap();
        assert!(vault.load().is_err());
    }
}
