//! Zero-copy extent view (`DaxExtentView`) over contiguous backing buffers.

use crate::sal::raw;

/// Immutable zero-copy view over a contiguous extent slice.
#[derive(Debug, Clone, Copy)]
pub struct DaxExtentView<'a> {
    data: &'a [u8],
}

impl<'a> DaxExtentView<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub const fn len(&self) -> usize {
        self.data.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn slice(&self, offset: usize, len: usize) -> Option<&'a [u8]> {
        raw::read_bytes_checked(self.data, offset, len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dax_extent_view_bounds_checked() {
        let backing = b"muabase-dax-extent";
        let view = DaxExtentView::new(backing);
        assert_eq!(view.slice(0, 7), Some(&b"muabase"[..]));
        assert_eq!(view.slice(8, 3), Some(&b"dax"[..]));
        assert_eq!(view.slice(15, 10), None);
    }
}
