use crate::config::{DC_IDX_POS, HANDSHAKE_LEN, PROTO_TAG_POS, ZERO64};
use aes::cipher::{KeyIvInit, StreamCipher};
use byteorder::{BigEndian, ByteOrder, LittleEndian};

type Aes256Ctr = ctr::Ctr64BE<aes::Aes256>;

// ---------------------------------------------------------------------------
// TrackedStream — эмулирует Go cipher.Stream с поддержкой Clone() через
// "промотку" keystream на processed байт.
// ---------------------------------------------------------------------------

pub struct TrackedStream {
    key: Vec<u8>,
    iv: Vec<u8>,
    processed: u64,
    stream: Aes256Ctr,
}

impl TrackedStream {
    pub fn new(key: &[u8], iv: &[u8]) -> TrackedStream {
        let stream = Aes256Ctr::new(key.into(), iv.into());
        TrackedStream {
            key: key.to_vec(),
            iv: iv.to_vec(),
            processed: 0,
            stream,
        }
    }

    // XOR in place (dst == src в нашем использовании)
    pub fn xor(&mut self, data: &mut [u8]) {
        self.stream.apply_keystream(data);
        self.processed += data.len() as u64;
    }

    pub fn clone_state(&self) -> TrackedStream {
        let mut clone_stream = Aes256Ctr::new(self.key.as_slice().into(), self.iv.as_slice().into());
        let mut dummy = [0u8; 16384];
        let mut rem = self.processed;
        while rem > 0 {
            let n = if rem > 16384 { 16384 } else { rem as usize };
            clone_stream.apply_keystream(&mut dummy[..n]);
            rem -= n as u64;
        }
        TrackedStream {
            key: self.key.clone(),
            iv: self.iv.clone(),
            processed: self.processed,
            stream: clone_stream,
        }
    }
}

pub fn new_aes_ctr(key: &[u8], iv: &[u8]) -> TrackedStream {
    TrackedStream::new(key, iv)
}

// ---------------------------------------------------------------------------
// MTProto Splitter
// ---------------------------------------------------------------------------

/// MTProxy encodes media with a negative signed DC ID; the 10000 offset
/// is reserved for test DCs, NOT production media.
/// https://core.telegram.org/mtproto/mtproto-transports#transport-obfuscation
pub fn decode_mtproxy_dc(raw: i16) -> (i32, bool, bool) {
    let magnitude = i32::from(raw).abs();
    let test = magnitude >= 10_000;
    (if test { magnitude - 10_000 } else { magnitude }, raw < 0, test)
}

/// Direct TCP/WebSocket relay routes already select the environment via
/// the endpoint. Keep the existing normalized signed DC in the relay
/// header (production DC2 media = -2; DC2 chat = +2).
pub fn relay_dc_index(dc: i32, media: bool) -> Option<i16> {
    if !(1..10_000).contains(&dc) { return None; }
    i16::try_from(if media { -dc } else { dc }).ok()
}

/// Encrypt the initialization record exactly once and keep the CTR stream
/// advanced by 64 bytes. Only the encrypted final eight bytes go on wire.
pub fn seal_relay_header(
    init: &mut [u8; HANDSHAKE_LEN],
    proto: u32,
    dc_index: i16,
    tail_random: [u8; 2],
    encryptor: &mut TrackedStream,
) {
    let mut plain = *init;
    LittleEndian::write_u32(&mut plain[PROTO_TAG_POS..PROTO_TAG_POS + 4], proto);
    LittleEndian::write_i16(&mut plain[DC_IDX_POS..DC_IDX_POS + 2], dc_index);
    plain[DC_IDX_POS + 2..HANDSHAKE_LEN].copy_from_slice(&tail_random);
    encryptor.xor(&mut plain);
    init[PROTO_TAG_POS..].copy_from_slice(&plain[PROTO_TAG_POS..]);
}

pub const PROTO_ABRIDGED: i32 = 0;
pub const PROTO_INTERMEDIATE: i32 = 1;
pub const PROTO_PADDED_INTERMEDIATE: i32 = 2;

pub fn proto_tag_to_type(proto: u32) -> i32 {
    match proto {
        0xEEEEEEEE => PROTO_INTERMEDIATE,
        0xDDDDDDDD => PROTO_PADDED_INTERMEDIATE,
        _ => PROTO_ABRIDGED,
    }
}

pub struct MsgSplitter {
    stream: Aes256Ctr,
    proto_type: i32,
    cipher_buf: Vec<u8>,
    plain_buf: Vec<u8>,
    disabled: bool,
}

impl MsgSplitter {
    pub fn new(init_data: &[u8], proto: u32) -> Option<MsgSplitter> {
        if init_data.len() < 56 {
            return None;
        }
        let mut stream = Aes256Ctr::new(init_data[8..40].into(), init_data[40..56].into());
        let mut skip = [0u8; 64];
        skip.copy_from_slice(&ZERO64);
        stream.apply_keystream(&mut skip);
        Some(MsgSplitter {
            stream,
            proto_type: proto_tag_to_type(proto),
            cipher_buf: Vec::new(),
            plain_buf: Vec::new(),
            disabled: false,
        })
    }

    pub fn split(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        if chunk.is_empty() {
            return Vec::new();
        }
        if self.disabled {
            return vec![chunk.to_vec()];
        }

        self.cipher_buf.extend_from_slice(chunk);
        let mut decrypted = chunk.to_vec();
        self.stream.apply_keystream(&mut decrypted);
        self.plain_buf.extend_from_slice(&decrypted);

        // Порт MsgSplitter.split из proxy/bridge.py: идём по буферу с offset,
        // а не удаляем каждый пакет с начала (иначе O(N^2) на чанке с кучей
        // мелких пакетов). Один trailing del в конце — O(N).
        let mut parts: Vec<Vec<u8>> = Vec::new();
        let mut offset: usize = 0;
        let buf_len = self.cipher_buf.len();
        while offset < buf_len {
            let avail = buf_len - offset;
            let pkt_len = self.next_packet_len_at(offset, avail);
            match pkt_len {
                None => break,
                Some(0) => {
                    parts.push(self.cipher_buf[offset..].to_vec());
                    offset = buf_len;
                    self.disabled = true;
                    break;
                }
                Some(n) => {
                    parts.push(self.cipher_buf[offset..offset + n].to_vec());
                    offset += n;
                }
            }
        }

        if offset > 0 {
            self.cipher_buf.drain(..offset);
            self.plain_buf.drain(..offset);
        }
        parts
    }

    /// Complete the first media packet, then preserve all remaining bytes in
    /// order as one passthrough frame. An incomplete first packet remains
    /// buffered until the next read, regardless of TCP read boundaries.
    pub fn split_first_media(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        let mut parts = self.split(chunk);
        if parts.is_empty() {
            return parts;
        }
        let mut rest = parts.split_off(1).concat();
        for tail in self.flush() {
            rest.extend_from_slice(&tail);
        }
        self.disabled = true;
        if !rest.is_empty() {
            parts.push(rest);
        }
        parts
    }

    pub fn flush(&mut self) -> Vec<Vec<u8>> {
        if self.cipher_buf.is_empty() {
            return Vec::new();
        }
        let tail = self.cipher_buf.clone();
        self.cipher_buf.clear();
        self.plain_buf.clear();
        vec![tail]
    }

    fn next_packet_len_at(&self, offset: usize, avail: usize) -> Option<usize> {
        if avail == 0 || self.plain_buf.len() <= offset {
            return None;
        }
        match self.proto_type {
            PROTO_ABRIDGED => self.next_abridged_len_at(offset, avail),
            PROTO_INTERMEDIATE | PROTO_PADDED_INTERMEDIATE => {
                self.next_intermediate_len_at(offset, avail)
            }
            _ => Some(0),
        }
    }

    fn next_abridged_len_at(&self, offset: usize, avail: usize) -> Option<usize> {
        // Порт _next_abridged_len: long-form при first == 0x7F **или** 0xFF.
        let first = self.plain_buf[offset];
        let (header_len, payload_len) = if first == 0x7F || first == 0xFF {
            if avail < 4 {
                return None;
            }
            let payload = ((self.plain_buf[offset + 1] as usize)
                | ((self.plain_buf[offset + 2] as usize) << 8)
                | ((self.plain_buf[offset + 3] as usize) << 16))
                * 4;
            (4usize, payload)
        } else {
            let payload = (first as usize & 0x7F) * 4;
            (1usize, payload)
        };
        if payload_len == 0 {
            return Some(0);
        }
        let pkt_len = header_len + payload_len;
        if avail < pkt_len {
            return None;
        }
        Some(pkt_len)
    }

    fn next_intermediate_len_at(&self, offset: usize, avail: usize) -> Option<usize> {
        if avail < 4 {
            return None;
        }
        let payload_len =
            (LittleEndian::read_u32(&self.plain_buf[offset..offset + 4]) & 0x7FFFFFFF) as usize;
        if payload_len == 0 {
            return Some(0);
        }
        let pkt_len = 4 + payload_len;
        if avail < pkt_len {
            return None;
        }
        Some(pkt_len)
    }

    #[allow(dead_code)]
    fn next_packet_len(&self) -> i64 {
        if self.plain_buf.is_empty() {
            return -1;
        }
        match self.proto_type {
            PROTO_ABRIDGED => {
                let raw_first = self.plain_buf[0];
                let header_len;
                let payload_len;
                if raw_first == 0x7F || raw_first == 0xFF {
                    if self.plain_buf.len() < 4 {
                        return -1;
                    }
                    payload_len = ((self.plain_buf[1] as i64)
                        | ((self.plain_buf[2] as i64) << 8)
                        | ((self.plain_buf[3] as i64) << 16))
                        * 4;
                    header_len = 4;
                } else {
                    let first = raw_first & 0x7F;
                    payload_len = (first as i64) * 4;
                    header_len = 1;
                }
                if payload_len <= 0 {
                    return 0;
                }
                let pkt_len = header_len + payload_len;
                if (self.plain_buf.len() as i64) < pkt_len {
                    return -1;
                }
                pkt_len
            }
            PROTO_INTERMEDIATE | PROTO_PADDED_INTERMEDIATE => {
                if self.plain_buf.len() < 4 {
                    return -1;
                }
                let payload_len =
                    (LittleEndian::read_u32(&self.plain_buf[..4]) & 0x7FFFFFFF) as i64;
                if payload_len <= 0 {
                    return 0;
                }
                let pkt_len = 4 + payload_len;
                if (self.plain_buf.len() as i64) < pkt_len {
                    return -1;
                }
                pkt_len
            }
            _ => 0,
        }
    }
}

// ---------------------------------------------------------------------------
// XOR mask (websocket frame masking) — оптимизированный вариант
// ---------------------------------------------------------------------------

pub fn xor_mask_in_place(data: &mut [u8], mask: &[u8]) {
    let n = data.len();
    if n == 0 {
        return;
    }
    let mask8: u64 = (mask[0] as u64)
        | ((mask[1] as u64) << 8)
        | ((mask[2] as u64) << 16)
        | ((mask[3] as u64) << 24)
        | ((mask[0] as u64) << 32)
        | ((mask[1] as u64) << 40)
        | ((mask[2] as u64) << 48)
        | ((mask[3] as u64) << 56);

    let mut i = 0;
    while i + 8 <= n {
        let v = LittleEndian::read_u64(&data[i..]);
        LittleEndian::write_u64(&mut data[i..], v ^ mask8);
        i += 8;
    }
    while i < n {
        data[i] ^= mask[i & 3];
        i += 1;
    }
}

#[allow(dead_code)]
pub fn write_be_u16(buf: &mut [u8], v: u16) {
    BigEndian::write_u16(buf, v);
}
#[allow(dead_code)]
pub fn write_be_u64(buf: &mut [u8], v: u64) {
    BigEndian::write_u64(buf, v);
}

#[cfg(test)]
mod relay_header_tests {
    use super::*;

    #[test]
    fn production_media_sign_and_test_offset_are_distinct() {
        for dc in 1..=5 {
            assert_eq!(decode_mtproxy_dc(dc as i16), (dc, false, false));
            assert_eq!(decode_mtproxy_dc(-dc as i16), (dc, true, false));
            assert_eq!(decode_mtproxy_dc((10_000 + dc) as i16), (dc, false, true));
            assert_eq!(decode_mtproxy_dc(-(10_000 + dc) as i16), (dc, true, true));
            assert_eq!(relay_dc_index(dc, false), Some(dc as i16));
            assert_eq!(relay_dc_index(dc, true), Some(-dc as i16));
        }
        assert_eq!(decode_mtproxy_dc(i16::MIN), (22768, true, true));
        assert_eq!(relay_dc_index(0, true), None);
        assert_eq!(relay_dc_index(10002, true), None);
        assert_eq!(relay_dc_index(203, true), Some(-203));
    }

    #[test]
    fn relay_header_roundtrip_preserves_key_material_and_stream_position() {
        for (dc, media) in [(1, true), (2, true), (4, true), (5, true), (2, false), (203, true)] {
            let mut init = [0x53u8; HANDSHAKE_LEN];
            let original = init;
            let mut enc = new_aes_ctr(&init[8..40], &init[40..56]);
            let idx = relay_dc_index(dc, media).unwrap();
            seal_relay_header(&mut init, 0xDDDDDDDD, idx, [9, 7], &mut enc);
            assert_eq!(&init[..PROTO_TAG_POS], &original[..PROTO_TAG_POS]);
            let mut dec = new_aes_ctr(&init[8..40], &init[40..56]);
            let mut clear = init;
            dec.xor(&mut clear);
            assert_eq!(LittleEndian::read_u32(&clear[56..60]), 0xDDDDDDDD);
            assert_eq!(LittleEndian::read_i16(&clear[60..62]), idx);
            assert_eq!(&clear[62..64], &[9, 7]);
            let mut payload = [0x12u8; 37];
            enc.xor(&mut payload);
            dec.xor(&mut payload);
            assert_eq!(payload, [0x12u8; 37]);
        }
    }
}

#[cfg(test)]
mod first_media_split_tests {
    use super::*;
    use crate::config::PROTO_TAG_INTERMEDIATE;

    #[test]
    fn first_media_packet_spans_reads_and_preserves_every_trailing_byte() {
        let init = [0u8; 64];
        let mut splitter = MsgSplitter::new(&init, PROTO_TAG_INTERMEDIATE).unwrap();
        let mut cipher = Aes256Ctr::new(init[8..40].into(), init[40..56].into());
        let mut skip = [0u8; 64];
        cipher.apply_keystream(&mut skip);
        let mut wire = Vec::new();
        for byte in [1u8, 2, 3] {
            wire.extend_from_slice(&4u32.to_le_bytes());
            wire.extend_from_slice(&[byte; 4]);
        }
        cipher.apply_keystream(&mut wire);
        assert!(splitter.split_first_media(&wire[..3]).is_empty());
        let parts = splitter.split_first_media(&wire[3..19]);
        assert_eq!(parts, vec![wire[..8].to_vec(), wire[8..19].to_vec()]);
        assert!(splitter.flush().is_empty());
        assert_eq!(splitter.split_first_media(&wire[19..]), vec![wire[19..].to_vec()]);
    }
}
