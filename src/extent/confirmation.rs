//! The only constructor of confirmed extent evidence. Digest production is
//! the integration's trusted boundary: keyed BLAKE3 of the requested visible
//! bytes, under stable file markers, or an equally strong permitted digest.
use super::{Candidate, EqualRun, FilePos};

/// Cannot be constructed outside this module. Public planner model fields
/// still permit a caller to bypass this API intentionally.
///
/// ```compile_fail
/// fn forge(candidate: clarified::extent::Candidate) -> clarified::extent::Confirmed {
///     clarified::extent::Confirmed { candidate }
/// }
/// ```
#[derive(Debug)]
pub struct Confirmed {
    candidate: Candidate,
}
impl Confirmed {
    /// Expands compact periodic members into the planner's owned output.
    pub fn into_equal_run(self) -> EqualRun {
        EqualRun {
            members: self.candidate.members().collect(),
            len: self.candidate.len_bytes(),
        }
    }
}

/// Confirm every member, stopping at a mismatch or error. The digest provider
/// must bind its result to these bytes and current file markers. Reusing the
/// weak native checksum as this digest would violate the contract.
pub fn confirm<E>(
    candidate: Candidate,
    mut digest: impl FnMut(FilePos, u64) -> Result<[u8; 32], E>,
) -> Result<Option<Confirmed>, E> {
    let mut expected = None;
    for member in candidate.members() {
        let actual = digest(member, candidate.len_bytes())?;
        if expected.is_some_and(|expected| actual != expected) {
            return Ok(None);
        }
        expected = Some(actual);
    }
    Ok(Some(Confirmed { candidate }))
}
