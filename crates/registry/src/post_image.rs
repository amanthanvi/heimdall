//! Post-image construction and the post-write checks (ADR-0008 D5 §6.3, §6.8; m03-plan
//! U5): [`post_image_without`], [`check_post_append`], [`check_post_remove`].
//!
//! ⟨wave 4, round 2⟩ **Digest forms** (ADR-0008 §17.21 item 4): the runtime never
//! stores an inspected registry's foreign bytes, so the checks also take the image
//! by its length and SHA-256 ([`ImageDigest`]); "starts with the image" is then
//! "the first `len` bytes hash to it", which a different prefix cannot meet.
//!
//! **Byte-preserving.** A registry is split into lines at `\n` only
//! ([`crate::line::lines`]); a line's bytes are everything up to its `\n`, so a `\r`
//! (CRLF), a BOM, comments, options and trailing spaces are part of the line they are
//! on. Removing a line removes its bytes and its own `\n` (if it has one), nothing
//! else: every other byte of the preimage is kept, in order. A line "equal to our
//! line" is byte-for-byte equal; a near-duplicate (another principal, a trailing
//! space, a `\r`) is a different line.
//!
//! ⟨M06 W3⟩ The line selection and both post-write rules are [`crate::keys_file`]'s (the
//! one authorized_keys safety module, shared with the runner's management-line writer);
//! this module supplies the enrollment selector ("contains the marker") and the digests.
//!
//! A line **containing the marker** but not equal to our line makes
//! [`post_image_without`] refuse: the removal never rewrites a line it did not write
//! (`held`, `registry_line_damaged`; D5 §6.8 step 2).
//!
//! ⟨M09 T03A-01⟩ **An unmarked copy of our line.** Our line puts the complete
//! authorization (`cert-authority,principals="…"` and the CA key) before the comment that
//! carries the marker, so a short write can leave a line sshd accepts with the marker cut
//! or missing. A line whose authorization part is exactly ours and that does not carry
//! the intact marker ([`is_unmarked_copy`]) is never read as "absent": the strict
//! [`post_image_without`] refuses it as damaged (`held` for targeted repair), and so does
//! an append's reconcile (`crate::fence`), which tells the owner's own copy (already in
//! the append's inspected preimage) from a short write of ours ([`unmarked_copies_after`]).
//!
//! ⟨W-RC1, the orchestrator's ruling 17⟩ **Removal and rollback** take out only Heimdall's
//! marked line ([`post_image_without_marked`]) and keep every unmarked copy, which the
//! caller names ([`unmarked_copy_lines`]): an apply-side hold stops a cut copy of ours
//! before activation, and the removal is an atomic rename, so an unmarked copy beside our
//! verified marked line is not this enrollment's write. With no marked line, an unmarked
//! copy still holds (it may be our cut append).

use heimdall_domain::enrollment::HoldReason;

use heimdall_domain::projection::Sha256Hex;

use crate::keys_file::{self, PostCheckError};
use crate::line::{contains, marker_of};

/// A registry image kept by its length and SHA-256 only (§17.21 item 4: the
/// journal never stores another key's line or a comment).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImageDigest {
    /// The image's length in bytes.
    pub len: u64,
    /// Its SHA-256.
    pub sha256: Sha256Hex,
}

impl ImageDigest {
    /// The digest of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> ImageDigest {
        ImageDigest {
            len: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            sha256: Sha256Hex::of(bytes),
        }
    }

    /// Whether `bytes` starts with the image (or equals it).
    #[must_use]
    pub fn is_prefix_of(&self, bytes: &[u8]) -> bool {
        usize::try_from(self.len)
            .ok()
            .and_then(|n| bytes.get(..n))
            .is_some_and(|head| Sha256Hex::of(head) == self.sha256)
    }
}

/// Why no post-image was built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PostImageError {
    /// The expected line carries no valid marker.
    #[error("the expected registry line has no valid marker")]
    InvalidLine,
    /// These lines (1-based) contain the marker but differ from our line.
    #[error("registry lines {line_numbers:?} contain the marker but differ from the line")]
    MarkerLineDiffers {
        /// The 1-based line numbers.
        line_numbers: Vec<usize>,
    },
    /// ⟨M09 T03A-01⟩ These lines (1-based) carry our line's exact authorization part
    /// without its intact marker ([`is_unmarked_copy`]).
    #[error("registry lines {line_numbers:?} carry the line's authorization without its marker")]
    UnmarkedCopy {
        /// The 1-based line numbers.
        line_numbers: Vec<usize>,
    },
}

/// ⟨M09 T03A-01⟩ The authorization part of an expected line: everything before the space
/// that precedes its marker (the options and the CA key). `None` when `line` carries no
/// valid marker.
#[must_use]
pub fn authorization_part(line: &str) -> Option<&str> {
    let marker = marker_of(line)?;
    line.strip_suffix(marker)?.strip_suffix(' ')
}

/// ⟨M09 T03A-01⟩ Whether one registry line (`body`, without its `\n`) is an **unmarked
/// copy** of `line`: it does not contain `line`'s marker, and after any leading blanks it
/// is `line`'s exact authorization part followed by nothing or by a blank (a comment cut
/// short, missing or replaced). Such a line grants exactly what our line grants. A line
/// that is exactly the authorization part, one space and another enrollment's valid marker
/// is that enrollment's own intact line (two enrollments of the pair under one CA write
/// the same authorization part), never a copy of ours. A marker that is a proper prefix of
/// ours is ours cut short, not another enrollment's. `false` when `line` carries no valid
/// marker.
#[must_use]
pub fn is_unmarked_copy(body: &[u8], line: &str) -> bool {
    let (Some(marker), Some(auth)) = (marker_of(line), authorization_part(line)) else {
        return false;
    };
    if contains(body, marker.as_bytes()) {
        return false;
    }
    let start = body
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(body.len());
    let Some(rest) = body[start..].strip_prefix(auth.as_bytes()) else {
        return false;
    };
    if !rest
        .first()
        .is_none_or(|b| matches!(b, b' ' | b'\t' | b'\r'))
    {
        return false;
    }
    let other_enrollments_line = start == 0
        && rest
            .strip_prefix(b" ")
            .and_then(|m| std::str::from_utf8(m).ok())
            .is_some_and(|m| crate::line::marker_ok(m) && !marker.starts_with(m));
    !other_enrollments_line
}

/// ⟨M09 T03A-01⟩ How many lines of `content` are unmarked copies of `line`
/// ([`is_unmarked_copy`]).
#[must_use]
pub fn unmarked_copies(content: &[u8], line: &str) -> usize {
    unmarked_copies_after(content, line, None)
}

/// ⟨M09 T03A-01⟩ [`unmarked_copies`], not counting the copies an append's inspected
/// preimage already held: when `preimage` is given and `content` starts with it
/// ([`ImageDigest::is_prefix_of`]), a line that ends within the first `preimage.len`
/// bytes was there before the append and is the owner's. A line that runs past that
/// boundary, or any line when the preimage is not a prefix (or not given), counts.
#[must_use]
pub fn unmarked_copies_after(content: &[u8], line: &str, preimage: Option<&ImageDigest>) -> usize {
    let boundary = preimage
        .filter(|p| p.is_prefix_of(content))
        .and_then(|p| usize::try_from(p.len).ok())
        .unwrap_or(0);
    let mut start = 0usize;
    let mut count = 0usize;
    for piece in content.split_inclusive(|b| *b == b'\n') {
        let body = piece.strip_suffix(b"\n").unwrap_or(piece);
        let end = start.saturating_add(body.len());
        if end > boundary && is_unmarked_copy(body, line) {
            count = count.saturating_add(1);
        }
        start = start.saturating_add(piece.len());
    }
    count
}

/// Why a post-write check failed (the record goes `held`; D5 §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum PostWriteError {
    /// The expected line carries no valid marker.
    #[error("the expected registry line has no valid marker")]
    InvalidLine,
    /// After an append: not exactly one marker line, or it differs from our line.
    #[error("after the append {marker_lines} lines contain the marker, or ours differs")]
    LineDamaged {
        /// Lines containing the marker.
        marker_lines: usize,
    },
    /// After an append: the content without our line neither equals nor starts with
    /// the inspected preimage.
    #[error("the registry changed concurrently with the append")]
    PreimageChanged,
    /// After a removal: a line still contains the marker.
    #[error("after the removal {marker_lines} lines still contain the marker")]
    MarkerPresent {
        /// Lines containing the marker.
        marker_lines: usize,
    },
    /// After a removal: the content neither equals nor starts with the post-image.
    #[error("the registry changed concurrently with the removal")]
    PostImageChanged,
}

impl PostWriteError {
    /// The hold reason the record gets.
    #[must_use]
    pub fn hold_reason(self) -> HoldReason {
        match self {
            PostWriteError::LineDamaged { .. } | PostWriteError::MarkerPresent { .. } => {
                HoldReason::RegistryLineDamaged
            }
            PostWriteError::InvalidLine
            | PostWriteError::PreimageChanged
            | PostWriteError::PostImageChanged => HoldReason::PostWriteCheckFailed,
        }
    }
}

/// `preimage` minus exactly the lines equal to `line` (D5 §6.8 step 2). Every other
/// byte is kept in order. A preimage without our line is returned unchanged.
///
/// # Errors
/// [`PostImageError::MarkerLineDiffers`] when a line contains the marker but is not
/// `line`; ⟨M09 T03A-01⟩ [`PostImageError::UnmarkedCopy`] when a line is an unmarked copy
/// of `line` (module docs); [`PostImageError::InvalidLine`] when `line` has no valid
/// marker.
pub fn post_image_without(preimage: &[u8], line: &str) -> Result<Vec<u8>, PostImageError> {
    let post = post_image_without_marked(preimage, line)?;
    let unmarked = unmarked_copy_lines(preimage, line);
    if !unmarked.is_empty() {
        return Err(PostImageError::UnmarkedCopy {
            line_numbers: unmarked,
        });
    }
    Ok(post)
}

/// ⟨W-RC1, the orchestrator's ruling 17⟩ The removal's and the rollback's post-image:
/// `preimage` minus exactly the lines equal to `line`, refusing only a line that contains
/// the marker and differs ([`PostImageError::MarkerLineDiffers`]). An unmarked copy of
/// `line` ([`is_unmarked_copy`]) is kept byte for byte: it is not Heimdall's marked line,
/// so the removal leaves it and names it ([`unmarked_copy_lines`] of the post-image). The
/// caller decides that a reading with no marked line and an unmarked copy holds.
///
/// # Errors
/// [`PostImageError::MarkerLineDiffers`]; [`PostImageError::InvalidLine`] when `line`
/// has no valid marker.
pub fn post_image_without_marked(preimage: &[u8], line: &str) -> Result<Vec<u8>, PostImageError> {
    let marker = marker_of(line).ok_or(PostImageError::InvalidLine)?;
    let differing: Vec<usize> = crate::line::lines(preimage)
        .enumerate()
        .filter(|(_, body)| *body != line.as_bytes() && contains(body, marker.as_bytes()))
        .map(|(index, _)| index + 1)
        .collect();
    if !differing.is_empty() {
        return Err(PostImageError::MarkerLineDiffers {
            line_numbers: differing,
        });
    }
    Ok(keys_file::without(preimage, |body| body == line.as_bytes()))
}

/// ⟨W-RC1, ruling 17⟩ The 1-based numbers of the lines of `content` that are unmarked
/// copies of `line` ([`is_unmarked_copy`]); empty when `line` carries no valid marker.
#[must_use]
pub fn unmarked_copy_lines(content: &[u8], line: &str) -> Vec<usize> {
    crate::line::lines(content)
        .enumerate()
        .filter(|(_, body)| is_unmarked_copy(body, line))
        .map(|(index, _)| index + 1)
        .collect()
}

/// The post-write check after `append`, from its reported content `post` (D5 §6.3):
/// exactly one line contains the marker and equals `line` byte for byte, and the
/// content without it equals the inspected preimage `pre` or starts with it (an
/// administrator append landing after ours is allowed).
///
/// # Errors
/// [`PostWriteError`]: `LineDamaged`, `PreimageChanged` or `InvalidLine`.
pub fn check_post_append(pre: &[u8], post: &[u8], line: &str) -> Result<(), PostWriteError> {
    post_append(|without| without.starts_with(pre), post, line)
}

/// [`check_post_append`] with the inspected preimage by its digest.
///
/// # Errors
/// As [`check_post_append`].
pub fn check_post_append_digest(
    pre: &ImageDigest,
    post: &[u8],
    line: &str,
) -> Result<(), PostWriteError> {
    post_append(|without| pre.is_prefix_of(without), post, line)
}

/// ⟨M06 W3⟩ [`keys_file::check_added`] with the selector "contains the marker".
fn post_append(
    starts_with_pre: impl Fn(&[u8]) -> bool,
    post: &[u8],
    line: &str,
) -> Result<(), PostWriteError> {
    let marker = marker_of(line).ok_or(PostWriteError::InvalidLine)?;
    keys_file::check_added(
        post,
        |body| contains(body, marker.as_bytes()),
        line.as_bytes(),
        starts_with_pre,
    )
    .map_err(|e| match e {
        PostCheckError::Lines { selected } => PostWriteError::LineDamaged {
            marker_lines: selected,
        },
        PostCheckError::Prefix => PostWriteError::PreimageChanged,
    })
}

/// The post-write check after `remove`, from its reported content `post` (D5 §6.3):
/// no line contains `marker`, and the content equals `post_image` or starts with it
/// (a later administrator append).
///
/// # Errors
/// [`PostWriteError::MarkerPresent`] or [`PostWriteError::PostImageChanged`].
pub fn check_post_remove(
    post_image: &[u8],
    post: &[u8],
    marker: &str,
) -> Result<(), PostWriteError> {
    post_remove(post.starts_with(post_image), post, marker)
}

/// [`check_post_remove`] with the post-image by its digest.
///
/// # Errors
/// As [`check_post_remove`].
pub fn check_post_remove_digest(
    post_image: &ImageDigest,
    post: &[u8],
    marker: &str,
) -> Result<(), PostWriteError> {
    post_remove(post_image.is_prefix_of(post), post, marker)
}

/// ⟨M06 W3⟩ [`keys_file::check_removed`] with the selector "contains the marker".
fn post_remove(starts_with_image: bool, post: &[u8], marker: &str) -> Result<(), PostWriteError> {
    keys_file::check_removed(
        post,
        |body| contains(body, marker.as_bytes()),
        |_| starts_with_image,
    )
    .map_err(|e| match e {
        PostCheckError::Lines { selected } => PostWriteError::MarkerPresent {
            marker_lines: selected,
        },
        PostCheckError::Prefix => PostWriteError::PostImageChanged,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const LINE: &str = "cert-authority,principals=\"hm:d:a\" ssh-ed25519 AAAA heimdall:enr_1";

    #[test]
    fn removes_only_exact_lines() {
        let pre = format!("\u{feff}# c\r\nopt,x {LINE}x\nA\n{LINE}\nB");
        assert!(matches!(
            post_image_without(pre.as_bytes(), LINE),
            Err(PostImageError::MarkerLineDiffers { line_numbers }) if line_numbers == [2]
        ));
        let pre = format!("\u{feff}# c\r\nA\n{LINE}\nB");
        assert_eq!(
            post_image_without(pre.as_bytes(), LINE).unwrap(),
            "\u{feff}# c\r\nA\nB".as_bytes()
        );
        let pre = format!("A\n{LINE}");
        assert_eq!(post_image_without(pre.as_bytes(), LINE).unwrap(), b"A\n");
    }

    /// ⟨M09 T03A-01⟩ Another enrollment's intact line under the same CA (same
    /// authorization part, its own valid marker) is not an unmarked copy of ours: the
    /// removal removes exactly our line and keeps it. Our marker cut short (still a valid
    /// marker by syntax), a missing or replaced comment, or a changed line still is.
    #[test]
    fn another_enrollments_line_under_the_same_ca_is_not_an_unmarked_copy() {
        let ours = "cert-authority,principals=\"hm:d:a\" ssh-ed25519 AAAA \
                    heimdall:enr_00112233445566778899aabbccddeeff";
        let other = ours.replace("enr_0011", "enr_ff11");
        assert!(crate::line::marker_ok(marker_of(&other).unwrap()));
        assert!(!is_unmarked_copy(other.as_bytes(), ours));
        let pre = format!("A\n{ours}\n{other}\nB\n");
        assert_eq!(
            post_image_without(pre.as_bytes(), ours).unwrap(),
            format!("A\n{other}\nB\n").into_bytes()
        );
        let auth = authorization_part(ours).unwrap();
        for copy in [
            auth.to_owned(),
            format!("{auth} heimdall:enr_0011"),
            format!("{auth} heimdall:enr_"),
            format!("{auth} owner comment"),
            format!(" {other}"),
            format!("{other} extra"),
        ] {
            assert!(is_unmarked_copy(copy.as_bytes(), ours), "{copy:?}");
        }
    }

    /// ⟨W-RC1, ruling 17⟩ The removal's post-image takes out only the marked line: an
    /// unmarked copy (the owner's identical line, or one cut short) stays byte for byte and
    /// is named by its line in the post-image; a marked line that differs still refuses.
    /// The strict form still refuses the copy (an append's checks).
    #[test]
    fn the_removal_post_image_keeps_and_names_unmarked_copies() {
        let auth = authorization_part(LINE).unwrap();
        let pre = format!("A\n{auth}\n{LINE}\n  {auth} owner\nB\n");
        let post = post_image_without_marked(pre.as_bytes(), LINE).unwrap();
        assert_eq!(post, format!("A\n{auth}\n  {auth} owner\nB\n").into_bytes());
        assert_eq!(unmarked_copy_lines(&post, LINE), [2, 3]);
        assert_eq!(unmarked_copy_lines(pre.as_bytes(), LINE), [2, 4]);
        assert!(matches!(
            post_image_without(pre.as_bytes(), LINE),
            Err(PostImageError::UnmarkedCopy { line_numbers }) if line_numbers == [2, 4]
        ));
        let differs = format!("{pre}{LINE} x\n");
        assert!(matches!(
            post_image_without_marked(differs.as_bytes(), LINE),
            Err(PostImageError::MarkerLineDiffers { line_numbers }) if line_numbers == [6]
        ));
        assert_eq!(
            post_image_without_marked(b"A\n", "no marker"),
            Err(PostImageError::InvalidLine)
        );
        assert!(unmarked_copy_lines(pre.as_bytes(), "no marker").is_empty());
    }

    #[test]
    fn append_check() {
        let pre = b"A\nB";
        let post = format!("A\nB\n{LINE}\nC\n");
        assert_eq!(check_post_append(pre, post.as_bytes(), LINE), Ok(()));
        let joined = format!("A\nB\nC{LINE}\n");
        assert!(matches!(
            check_post_append(pre, joined.as_bytes(), LINE),
            Err(PostWriteError::LineDamaged { .. })
        ));
        let lost = format!("A\n{LINE}\n");
        assert_eq!(
            check_post_append(pre, lost.as_bytes(), LINE),
            Err(PostWriteError::PreimageChanged)
        );
        assert_eq!(
            check_post_remove(b"A\n", b"A\nX\n", "heimdall:enr_1"),
            Ok(())
        );
        assert_eq!(
            check_post_remove(b"A\nB\n", b"A\n", "heimdall:enr_1"),
            Err(PostWriteError::PostImageChanged)
        );
    }

    /// ⟨round 2⟩ §17.21 item 4: the digest forms agree with the byte forms.
    #[test]
    fn digest_checks_agree_with_byte_checks() {
        let pre = b"# owner note\nssh-ed25519 BBBB other\n".to_vec();
        let pre_d = ImageDigest::of(&pre);
        let post = [pre.clone(), format!("{LINE}\n").into_bytes()].concat();
        assert_eq!(check_post_append_digest(&pre_d, &post, LINE), Ok(()));
        assert_eq!(check_post_append(&pre, &post, LINE), Ok(()));
        let later = [post.clone(), b"admin\n".to_vec()].concat();
        assert_eq!(check_post_append_digest(&pre_d, &later, LINE), Ok(()));
        let changed = [
            b"# other note\nssh-ed25519 BBBB other\n".to_vec(),
            format!("{LINE}\n").into_bytes(),
        ]
        .concat();
        assert_eq!(
            check_post_append_digest(&pre_d, &changed, LINE),
            Err(PostWriteError::PreimageChanged)
        );
        assert_eq!(
            check_post_append(&pre, &changed, LINE),
            Err(PostWriteError::PreimageChanged)
        );
        let image = ImageDigest::of(b"A\n");
        assert_eq!(
            check_post_remove_digest(&image, b"A\nB\n", "heimdall:enr_1"),
            Ok(())
        );
        assert_eq!(
            check_post_remove_digest(&ImageDigest::of(b"A\nB\n"), b"A\n", "heimdall:enr_1"),
            Err(PostWriteError::PostImageChanged)
        );
        assert!(!ImageDigest::of(b"AB").is_prefix_of(b"A"));
        assert!(ImageDigest::of(b"").is_prefix_of(b"anything"));
    }
}
