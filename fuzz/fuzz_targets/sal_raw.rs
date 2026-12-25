#![no_main]

use libfuzzer_sys::fuzz_target;
use veritrie::sal::{raw, SalConfig, SegmentAllocator};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let offset = u16::from_le_bytes([data[0], data[1]]) as usize % 512;
    let payload = &data[2..];

    // Fuzz isolated unsafe primitives in sal::raw
    let mut buf = [0u8; 256];
    if raw::write_bytes_checked(&mut buf, offset, payload).is_some() {
        let read_back = raw::read_bytes_checked(&buf, offset, payload.len());
        assert_eq!(read_back, Some(payload));
    }

    // Fuzz SegmentAllocator append + read roundtrip
    let mut sal = SegmentAllocator::in_memory(SalConfig {
        segment_bytes: 4096,
        hot_segment_cap: 4,
    });
    if let Ok(addr) = sal.append(payload) {
        assert_eq!(sal.read(addr).unwrap(), payload);
    }
});
