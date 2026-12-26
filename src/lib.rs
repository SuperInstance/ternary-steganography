//! # ternary-steganography
//!
//! Hide information in ternary strategy noise.
//!
//! Encode and decode messages within ternary strategy patterns using
//! various steganographic techniques: bit embedding, pattern encoding,
//! frequency modulation, and statistical steganography.
//!
//! This hides nothing from someone who looks at the statistics, and encrypts
//! nothing.

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

/// A ternary value: -1, 0, +1
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Trit {
    Neg,
    Zero,
    Pos,
}

impl Trit {
    pub fn to_i8(self) -> i8 {
        match self {
            Trit::Neg => -1,
            Trit::Zero => 0,
            Trit::Pos => 1,
        }
    }

    pub fn from_i8(v: i8) -> Option<Self> {
        match v {
            -1 => Some(Trit::Neg),
            0 => Some(Trit::Zero),
            1 => Some(Trit::Pos),
            _ => None,
        }
    }

    /// Convert to trit digit (0, 1, 2)
    pub fn digit(self) -> u8 {
        match self {
            Trit::Neg => 0,
            Trit::Zero => 1,
            Trit::Pos => 2,
        }
    }

    pub fn from_digit(d: u8) -> Option<Self> {
        match d {
            0 => Some(Trit::Neg),
            1 => Some(Trit::Zero),
            2 => Some(Trit::Pos),
            _ => None,
        }
    }
}

/// A ternary strategy sequence
#[derive(Debug, Clone)]
pub struct TernarySequence {
    trits: Vec<Trit>,
}

impl TernarySequence {
    pub fn new(trits: Vec<Trit>) -> Self {
        TernarySequence { trits }
    }

    /// Values other than -1, 0 and 1 are left out.
    pub fn from_i8(values: &[i8]) -> Self {
        TernarySequence {
            trits: values.iter().filter_map(|&v| Trit::from_i8(v)).collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.trits.len()
    }

    pub fn is_empty(&self) -> bool {
        self.trits.is_empty()
    }

    pub fn trits(&self) -> &[Trit] {
        &self.trits
    }

    pub fn push(&mut self, trit: Trit) {
        self.trits.push(trit);
    }

    pub fn get(&self, idx: usize) -> Option<Trit> {
        self.trits.get(idx).copied()
    }

    pub fn set(&mut self, idx: usize, trit: Trit) {
        if idx < self.trits.len() {
            self.trits[idx] = trit;
        }
    }

    /// Compute capacity for embedding bits
    pub fn bit_capacity(&self, bits_per_trit: usize) -> usize {
        self.trits.len() * bits_per_trit
    }
}

// ─── Bit-level Embedding ───────────────────────────────────────────

/// Simple bit embedding: encode binary data in ternary values
/// Uses 1 bit per trit: Neg/Zero = 0, Pos = 1
pub struct BitEmbedder {
    _bits_per_trit: usize,
}

impl BitEmbedder {
    pub fn new(bits_per_trit: usize) -> Self {
        BitEmbedder {
            _bits_per_trit: bits_per_trit.min(1),
        }
    }

    /// Encode bytes into a ternary sequence carrier
    pub fn encode(&self, carrier: &TernarySequence, data: &[u8]) -> Option<TernarySequence> {
        let bits_needed = data.len() * 8;
        if bits_needed > carrier.len() {
            return None;
        }

        let mut result = carrier.clone();
        let mut bit_idx = 0;

        for &byte in data {
            for shift in (0..8).rev() {
                let bit = (byte >> shift) & 1;
                let trit = if bit == 1 { Trit::Pos } else { Trit::Neg };
                result.set(bit_idx, trit);
                bit_idx += 1;
            }
        }
        Some(result)
    }

    /// Decode bytes from an encoded ternary sequence
    pub fn decode(&self, encoded: &TernarySequence, byte_count: usize) -> Option<Vec<u8>> {
        if byte_count > encoded.len() / 8 {
            return None;
        }
        let mut result = Vec::with_capacity(byte_count);
        let mut bit_idx = 0;

        for _ in 0..byte_count {
            let mut byte = 0u8;
            for shift in (0..8).rev() {
                let trit = encoded.get(bit_idx)?;
                let bit = if trit == Trit::Pos { 1 } else { 0 };
                byte |= bit << shift;
                bit_idx += 1;
            }
            result.push(byte);
        }
        Some(result)
    }
}

// ─── Pattern Encoding ──────────────────────────────────────────────

/// Encode messages as specific ternary patterns
pub struct PatternEncoder {
    /// Pattern length per character
    pattern_len: usize,
}

impl PatternEncoder {
    /// `pattern_len` is kept within 2..=13; 13 trits hold any `char`.
    pub fn new(pattern_len: usize) -> Self {
        PatternEncoder {
            pattern_len: pattern_len.clamp(2, 13),
        }
    }

    /// Encode a message, or `None` if a character needs more than
    /// `pattern_len` trits.
    pub fn encode(&self, message: &str) -> Option<TernarySequence> {
        let mut trits = Vec::new();
        for ch in message.chars() {
            trits.extend(Self::to_base3(ch as u32, self.pattern_len)?);
        }
        Some(TernarySequence::new(trits))
    }

    /// Decode a string, or `None` if the trits are not whole characters.
    pub fn decode(&self, encoded: &TernarySequence) -> Option<String> {
        if !encoded.len().is_multiple_of(self.pattern_len) {
            return None;
        }
        encoded
            .trits
            .chunks(self.pattern_len)
            .map(|chunk| char::from_u32(Self::from_base3(chunk)))
            .collect()
    }

    /// Hide a message at the given positions. `None` if there are too few
    /// positions, or one is repeated or outside the carrier.
    pub fn stego_encode(
        &self,
        carrier: &TernarySequence,
        message: &str,
        positions: &[usize],
    ) -> Option<TernarySequence> {
        let encoded = self.encode(message)?;
        let used = positions.get(..encoded.len())?;
        let mut seen = std::collections::HashSet::new();
        if !used.iter().all(|&p| p < carrier.len() && seen.insert(p)) {
            return None;
        }
        let mut result = carrier.clone();
        for (&pos, &trit) in used.iter().zip(&encoded.trits) {
            result.set(pos, trit);
        }
        Some(result)
    }

    /// Extract `char_count` characters from the given positions.
    pub fn stego_decode(
        &self,
        carrier: &TernarySequence,
        positions: &[usize],
        char_count: usize,
    ) -> Option<String> {
        let used = positions.get(..char_count.checked_mul(self.pattern_len)?)?;
        let trits = used
            .iter()
            .map(|&p| carrier.get(p))
            .collect::<Option<Vec<_>>>()?;
        self.decode(&TernarySequence::new(trits))
    }

    fn to_base3(mut value: u32, len: usize) -> Option<Vec<Trit>> {
        let mut digits = vec![Trit::Neg; len]; // digit 0
        for slot in digits.iter_mut().rev() {
            *slot = Trit::from_digit((value % 3) as u8)?;
            value /= 3;
        }
        (value == 0).then_some(digits)
    }

    fn from_base3(trits: &[Trit]) -> u32 {
        trits.iter().fold(0, |v, &t| v * 3 + t.digit() as u32)
    }
}

// ─── Frequency Modulation ──────────────────────────────────────────

/// Encode data by modulating the frequency of ternary values
pub struct FrequencyModulator {
    window_size: usize,
}

impl FrequencyModulator {
    /// `window_size` is kept within 3..=65536. A window can carry
    /// `(n + 1) * (n + 2) / 2` different values, so 22 trits hold any byte.
    pub fn new(window_size: usize) -> Self {
        FrequencyModulator {
            window_size: window_size.clamp(3, 1 << 16),
        }
    }

    /// A window whose counts of `Neg`, `Zero` and `Pos` name `byte`, or `None`
    /// if the window is too short for that value.
    pub fn encode_byte(&self, byte: u8) -> Option<Vec<Trit>> {
        let n = self.window_size;
        // Number the count pairs by Neg count, then by Pos count.
        let mut rest = byte as usize;
        for neg in 0..=n {
            let row = n - neg + 1;
            if rest < row {
                let mut trits = vec![Trit::Neg; neg];
                trits.resize(n - rest, Trit::Zero);
                trits.resize(n, Trit::Pos);
                return Some(trits);
            }
            rest -= row;
        }
        None
    }

    /// Read a byte from one window, or `None` if it does not hold one.
    pub fn decode_byte(&self, trits: &[Trit]) -> Option<u8> {
        let n = self.window_size;
        if trits.len() != n {
            return None;
        }
        let neg = trits.iter().filter(|&&t| t == Trit::Neg).count();
        let pos = trits.iter().filter(|&&t| t == Trit::Pos).count();
        // Every row before `neg` holds at least one value.
        if neg >= 256 {
            return None;
        }
        let before: usize = (0..neg).map(|i| n - i + 1).sum();
        u8::try_from(before + pos).ok()
    }

    /// Encode data into a carrier sequence using frequency windows
    pub fn encode(&self, carrier: &TernarySequence, data: &[u8]) -> Option<TernarySequence> {
        if data.len() > carrier.len() / self.window_size {
            return None;
        }

        let mut result = carrier.clone();
        for (i, &byte) in data.iter().enumerate() {
            let offset = i * self.window_size;
            for (j, trit) in self.encode_byte(byte)?.into_iter().enumerate() {
                result.set(offset + j, trit);
            }
        }
        Some(result)
    }

    /// Decode `byte_count` bytes, or `None` if the carrier does not hold them.
    pub fn decode(&self, carrier: &TernarySequence, byte_count: usize) -> Option<Vec<u8>> {
        if byte_count > carrier.len() / self.window_size {
            return None;
        }
        carrier
            .trits
            .chunks(self.window_size)
            .take(byte_count)
            .map(|w| self.decode_byte(w))
            .collect()
    }
}

// ─── Statistical Steganography ─────────────────────────────────────

/// Steganography using statistical properties of ternary sequences
pub struct StatisticalStego {
    block_size: usize,
}

impl StatisticalStego {
    pub fn new(block_size: usize) -> Self {
        StatisticalStego {
            block_size: block_size.max(3),
        }
    }

    /// Compute statistics of a ternary block
    pub fn block_stats(trits: &[Trit]) -> (f64, f64, f64) {
        let n = trits.len() as f64;
        if n == 0.0 {
            return (0.0, 0.0, 0.0);
        }
        let neg = trits.iter().filter(|&&t| t == Trit::Neg).count() as f64 / n;
        let zero = trits.iter().filter(|&&t| t == Trit::Zero).count() as f64 / n;
        let pos = trits.iter().filter(|&&t| t == Trit::Pos).count() as f64 / n;
        (neg, zero, pos)
    }

    /// Encode a bit by shifting block statistics
    pub fn encode_bit(&self, block: &mut [Trit], bit: u8) {
        if block.len() < self.block_size {
            return;
        }
        // A strict majority decides the bit whatever the rest of the block holds.
        let value = match bit {
            0 => Trit::Neg,
            1 => Trit::Pos,
            _ => return,
        };
        let majority = block.len() / 2 + 1;
        block[..majority].fill(value);
    }

    /// Decode a bit from block statistics
    pub fn decode_bit(&self, block: &[Trit]) -> u8 {
        let (neg, _, pos) = Self::block_stats(block);
        if pos > neg {
            1
        } else {
            0
        }
    }

    /// Encode bytes into carrier using statistical modulation
    pub fn encode(&self, carrier: &TernarySequence, data: &[u8]) -> Option<TernarySequence> {
        if !self.fits(data.len(), carrier.len()) {
            return None;
        }

        let mut trits = carrier.trits.clone();
        let bits = data
            .iter()
            .flat_map(|&byte| (0..8).rev().map(move |shift| (byte >> shift) & 1));
        for (block, bit) in trits.chunks_mut(self.block_size).zip(bits) {
            self.encode_bit(block, bit);
        }
        Some(TernarySequence::new(trits))
    }

    fn fits(&self, byte_count: usize, len: usize) -> bool {
        byte_count
            .checked_mul(8)
            .and_then(|bits| bits.checked_mul(self.block_size))
            .is_some_and(|needed| needed <= len)
    }

    /// Decode `byte_count` bytes, or `None` if the carrier is too short.
    pub fn decode(&self, encoded: &TernarySequence, byte_count: usize) -> Option<Vec<u8>> {
        if !self.fits(byte_count, encoded.len()) {
            return None;
        }
        let bits: Vec<u8> = encoded
            .trits
            .chunks(self.block_size)
            .take(byte_count * 8)
            .map(|block| self.decode_bit(block))
            .collect();
        Some(
            bits.chunks(8)
                .map(|c| c.iter().fold(0, |byte, &bit| (byte << 1) | bit))
                .collect(),
        )
    }
}

// ─── Spread Spectrum ───────────────────────────────────────────────

/// Spread spectrum steganography using a key-based pattern
pub struct SpreadSpectrum {
    key: Vec<usize>,
    chip_rate: usize,
}

impl SpreadSpectrum {
    pub fn new(key: Vec<usize>, chip_rate: usize) -> Self {
        SpreadSpectrum {
            key,
            chip_rate: chip_rate.max(1),
        }
    }

    /// Generate a pseudo-random ternary sequence from the key
    pub fn generate_pattern(&self, length: usize) -> Vec<Trit> {
        let mut pattern = Vec::with_capacity(length);
        for (i, &key_byte) in self.key.iter().cycle().take(length).enumerate() {
            let val = (key_byte.wrapping_add(i)).wrapping_mul(31) % 3;
            pattern.push(Trit::from_digit(val as u8).unwrap_or(Trit::Zero));
        }
        pattern
    }

    /// Encode a bit using direct sequence spread spectrum
    pub fn encode_bit(&self, bit: u8, pattern: &[Trit]) -> Vec<Trit> {
        let sign = if bit == 1 { 1i8 } else { -1i8 };
        pattern
            .iter()
            .map(|&t| {
                let v = t.to_i8() * sign;
                Trit::from_i8(v.clamp(-1, 1)).unwrap_or(Trit::Zero)
            })
            .collect()
    }

    /// Decode a bit using correlation with the pattern
    pub fn decode_bit(&self, encoded: &[Trit], pattern: &[Trit]) -> u8 {
        let correlation: i64 = encoded
            .iter()
            .zip(pattern.iter())
            .map(|(&e, &p)| e.to_i8() as i64 * p.to_i8() as i64)
            .sum();
        if correlation > 0 {
            1
        } else {
            0
        }
    }

    /// Encode data into carrier
    pub fn encode(&self, carrier: &TernarySequence, data: &[u8]) -> Option<TernarySequence> {
        let pattern = self.usable_pattern(data.len(), carrier.len())?;
        let mut trits = carrier.trits.clone();
        let bits = data
            .iter()
            .flat_map(|&byte| (0..8).rev().map(move |shift| (byte >> shift) & 1));
        for (chunk, bit) in trits.chunks_mut(self.chip_rate).zip(bits) {
            chunk.copy_from_slice(&self.encode_bit(bit, &pattern));
        }
        Some(TernarySequence::new(trits))
    }

    /// The chip pattern, if the key can carry `byte_count` bytes in `len` trits:
    /// the key is not empty, the bytes fit, and the pattern is not all zero.
    fn usable_pattern(&self, byte_count: usize, len: usize) -> Option<Vec<Trit>> {
        let needed = byte_count.checked_mul(8)?.checked_mul(self.chip_rate)?;
        if needed > len || self.chip_rate > len {
            return None;
        }
        let pattern = self.generate_pattern(self.chip_rate);
        pattern.iter().any(|&t| t != Trit::Zero).then_some(pattern)
    }

    /// Decode `byte_count` bytes, or `None` where `encode` would refuse.
    pub fn decode(&self, encoded: &TernarySequence, byte_count: usize) -> Option<Vec<u8>> {
        let pattern = self.usable_pattern(byte_count, encoded.len())?;
        let bits: Vec<u8> = encoded
            .trits
            .chunks(self.chip_rate)
            .take(byte_count * 8)
            .map(|chunk| self.decode_bit(chunk, &pattern))
            .collect();
        Some(
            bits.chunks(8)
                .map(|c| c.iter().fold(0, |byte, &bit| (byte << 1) | bit))
                .collect(),
        )
    }
}

// ─── Capacity Analysis ─────────────────────────────────────────────

/// Analyze steganographic capacity of a ternary sequence
pub struct CapacityAnalyzer;

impl CapacityAnalyzer {
    /// Calculate maximum embeddable bytes for a given technique
    pub fn max_bytes(seq_len: usize, technique: &str) -> usize {
        match technique {
            "bit" => seq_len / 8,
            "pattern" => seq_len / 7,           // ~7 trits per ASCII char
            "frequency" => seq_len / 22,        // shortest window for any byte
            "statistical" => seq_len / (8 * 4), // block size 4
            "spread" => seq_len / (8 * 8),      // chip rate 8
            _ => 0,
        }
    }

    /// Calculate embedding efficiency (bits per modified trit)
    pub fn embedding_efficiency(data_len: usize, modified_trits: usize) -> f64 {
        if modified_trits == 0 {
            return 0.0;
        }
        (data_len as f64 * 8.0) / modified_trits as f64
    }

    /// How uneven the three values are, from 0 (balanced, or empty) to 1 (all
    /// one value). This does not detect hidden data by itself.
    pub fn detect_anomaly(seq: &TernarySequence) -> f64 {
        if seq.is_empty() {
            return 0.0;
        }
        let (neg, zero, pos) = StatisticalStego::block_stats(seq.trits());
        // Expected uniform distribution: 0.333 each
        let expected = 1.0 / 3.0;
        let deviation = (neg - expected).abs() + (zero - expected).abs() + (pos - expected).abs();
        // Higher deviation = more likely to contain hidden data
        deviation * 0.75 // the largest deviation is 4/3
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trit_conversions() {
        assert_eq!(Trit::Neg.to_i8(), -1);
        assert_eq!(Trit::Zero.to_i8(), 0);
        assert_eq!(Trit::Pos.to_i8(), 1);
        assert_eq!(Trit::from_i8(-1), Some(Trit::Neg));
        assert_eq!(Trit::from_i8(5), None);
    }

    #[test]
    fn test_trit_digits() {
        assert_eq!(Trit::Neg.digit(), 0);
        assert_eq!(Trit::Zero.digit(), 1);
        assert_eq!(Trit::Pos.digit(), 2);
        assert_eq!(Trit::from_digit(0), Some(Trit::Neg));
        assert_eq!(Trit::from_digit(3), None);
    }

    #[test]
    fn test_ternary_sequence_basic() {
        let seq = TernarySequence::from_i8(&[-1, 0, 1, -1, 0]);
        assert_eq!(seq.len(), 5);
        assert_eq!(seq.get(0), Some(Trit::Neg));
        assert_eq!(seq.get(2), Some(Trit::Pos));
        assert!(!seq.is_empty());
    }

    #[test]
    fn test_ternary_sequence_push() {
        let mut seq = TernarySequence::new(vec![]);
        seq.push(Trit::Pos);
        seq.push(Trit::Neg);
        assert_eq!(seq.len(), 2);
        assert_eq!(seq.get(0), Some(Trit::Pos));
    }

    #[test]
    fn test_bit_embedder_encode_decode() {
        let carrier = TernarySequence::from_i8(&[
            0, 1, -1, 0, 1, -1, 0, 1, -1, 0, 1, -1, 0, 1, -1, 0, 1, -1, 0, 1,
        ]);
        let embedder = BitEmbedder::new(1);
        let data = vec![0x41]; // 'A'
        let encoded = embedder.encode(&carrier, &data).unwrap();
        let decoded = embedder.decode(&encoded, 1).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_bit_embedder_insufficient_capacity() {
        let carrier = TernarySequence::from_i8(&[0, 1]);
        let embedder = BitEmbedder::new(1);
        let data = vec![0xFF, 0xFF];
        assert!(embedder.encode(&carrier, &data).is_none());
    }

    #[test]
    fn test_bit_embedder_multiple_bytes() {
        let carrier = TernarySequence::from_i8(&[
            0, 1, -1, 0, 1, -1, 0, 1, -1, 0, 1, -1, 0, 1, -1, 0, 1, -1, 0, 1, -1, 0, 1, -1,
        ]);
        let embedder = BitEmbedder::new(1);
        let data = vec![0x48, 0x69]; // "Hi"
        let encoded = embedder.encode(&carrier, &data).unwrap();
        let decoded = embedder.decode(&encoded, 2).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_pattern_encoder_basic() {
        let encoder = PatternEncoder::new(6);
        let encoded = encoder.encode("AB").unwrap();
        let decoded = encoder.decode(&encoded);
        assert_eq!(decoded.as_deref(), Some("AB"));
    }

    #[test]
    fn test_pattern_encoder_empty() {
        let encoder = PatternEncoder::new(4);
        let encoded = encoder.encode("").unwrap();
        assert_eq!(encoded.len(), 0);
        let decoded = encoder.decode(&encoded);
        assert_eq!(decoded.as_deref(), Some(""));
    }

    #[test]
    fn test_pattern_stego_encode_decode() {
        let carrier = TernarySequence::from_i8(&[0, 1, -1, 0, 1, -1, 0, 1, -1, 0, 1, -1, 0, 1]);
        let encoder = PatternEncoder::new(4);
        let positions = vec![0, 1, 2, 3, 4, 5, 6, 7];
        let encoded = encoder.stego_encode(&carrier, "A", &positions).unwrap();
        assert_eq!(encoded.len(), carrier.len());
    }

    #[test]
    fn test_frequency_modulator_encode_byte() {
        let modulator = FrequencyModulator::new(6);
        let trits = modulator.encode_byte(0x15).unwrap();
        assert_eq!(trits.len(), 6);
    }

    #[test]
    fn test_frequency_modulator_roundtrip() {
        let carrier = TernarySequence::from_i8(&[0; 88]);
        let modulator = FrequencyModulator::new(22);
        let data = vec![0x41, 0x42, 0x43, 0x00];
        let encoded = modulator.encode(&carrier, &data).unwrap();
        let decoded = modulator.decode(&encoded, 4);
        assert_eq!(decoded, Some(data));
    }

    #[test]
    fn test_frequency_modulator_insufficient() {
        let carrier = TernarySequence::from_i8(&[0; 3]);
        let modulator = FrequencyModulator::new(9);
        let data = vec![0x41, 0x42];
        assert!(modulator.encode(&carrier, &data).is_none());
    }

    #[test]
    fn test_statistical_stego_block_stats() {
        let trits = vec![Trit::Neg, Trit::Neg, Trit::Zero, Trit::Pos];
        let (neg, zero, pos) = StatisticalStego::block_stats(&trits);
        assert!((neg - 0.5).abs() < 0.01);
        assert!((zero - 0.25).abs() < 0.01);
        assert!((pos - 0.25).abs() < 0.01);
    }

    #[test]
    fn test_statistical_stego_bit() {
        let stego = StatisticalStego::new(8);
        let mut block = vec![Trit::Zero; 8];
        stego.encode_bit(&mut block, 1);
        assert_eq!(stego.decode_bit(&block), 1);
        stego.encode_bit(&mut block, 0);
        assert_eq!(stego.decode_bit(&block), 0);
    }

    #[test]
    fn test_statistical_stego_roundtrip() {
        let carrier = TernarySequence::from_i8(&[0; 256]);
        let stego = StatisticalStego::new(4);
        let data = vec![0xAB];
        let encoded = stego.encode(&carrier, &data).unwrap();
        let decoded = stego.decode(&encoded, 1);
        assert_eq!(decoded, Some(data));
    }

    #[test]
    fn test_spread_spectrum_pattern() {
        let ss = SpreadSpectrum::new(vec![42, 17, 99], 8);
        let pattern = ss.generate_pattern(10);
        assert_eq!(pattern.len(), 10);
        // All should be valid trits
        for t in &pattern {
            assert!(matches!(t, Trit::Neg | Trit::Zero | Trit::Pos));
        }
    }

    #[test]
    fn test_spread_spectrum_bit() {
        let ss = SpreadSpectrum::new(vec![42, 17], 8);
        let pattern = ss.generate_pattern(8);
        let encoded = ss.encode_bit(1, &pattern);
        assert_eq!(ss.decode_bit(&encoded, &pattern), 1);
        let encoded0 = ss.encode_bit(0, &pattern);
        assert_eq!(ss.decode_bit(&encoded0, &pattern), 0);
    }

    #[test]
    fn test_spread_spectrum_roundtrip() {
        let carrier = TernarySequence::from_i8(&[0; 128]);
        let ss = SpreadSpectrum::new(vec![42, 17, 99], 8);
        let data = vec![0x48];
        let encoded = ss.encode(&carrier, &data).unwrap();
        let decoded = ss.decode(&encoded, 1);
        assert_eq!(decoded, Some(data));
    }

    #[test]
    fn test_capacity_analyzer() {
        assert_eq!(CapacityAnalyzer::max_bytes(100, "bit"), 12);
        assert_eq!(CapacityAnalyzer::max_bytes(100, "pattern"), 14);
        assert!(CapacityAnalyzer::max_bytes(100, "unknown") == 0);
    }

    #[test]
    fn test_embedding_efficiency() {
        let eff = CapacityAnalyzer::embedding_efficiency(1, 8);
        assert!((eff - 1.0).abs() < 0.01);
    }

    #[test]
    fn test_detect_anomaly_uniform() {
        // Create a perfectly uniform sequence
        let trits: Vec<Trit> = (0..99)
            .map(|i| match i % 3 {
                0 => Trit::Neg,
                1 => Trit::Zero,
                _ => Trit::Pos,
            })
            .collect();
        let seq = TernarySequence::new(trits);
        let anomaly = CapacityAnalyzer::detect_anomaly(&seq);
        assert!(anomaly < 0.1); // Should be low for uniform
    }

    #[test]
    fn test_detect_anomaly_biased() {
        let trits = vec![Trit::Pos; 100];
        let seq = TernarySequence::new(trits);
        let anomaly = CapacityAnalyzer::detect_anomaly(&seq);
        assert!(anomaly > 0.5); // Should be high for biased
    }

    fn rng(seed: u64) -> impl FnMut(u64) -> u64 {
        let mut s = seed;
        move |n| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s % n
        }
    }

    #[test]
    fn test_every_codec_roundtrips_or_refuses() {
        let mut r = rng(17);
        for _ in 0..600 {
            let carrier: Vec<i8> = (0..600).map(|_| r(3) as i8 - 1).collect();
            let carrier = TernarySequence::from_i8(&carrier);
            let data: Vec<u8> = (0..r(3) + 1).map(|_| r(256) as u8).collect();

            let block = r(9) as usize;
            let st = StatisticalStego::new(block);
            let enc = st.encode(&carrier, &data).unwrap();
            assert_eq!(st.decode(&enc, data.len()).unwrap(), data, "block {block}");

            let window = r(40) as usize + 3;
            let fm = FrequencyModulator::new(window);
            let fits = data
                .iter()
                .all(|&b| (b as usize) < (window + 1) * (window + 2) / 2);
            match fm.encode(&carrier, &data) {
                Some(enc) => assert_eq!(fm.decode(&enc, data.len()).unwrap(), data),
                None => assert!(!fits || data.len() * window > carrier.len()),
            }

            let chips = r(8) as usize + 1;
            let key: Vec<usize> = (0..r(3) + 1).map(|_| r(100) as usize).collect();
            let ss = SpreadSpectrum::new(key, chips);
            if let Some(enc) = ss.encode(&carrier, &data) {
                assert_eq!(ss.decode(&enc, data.len()).unwrap(), data);
            } else {
                assert!(ss.generate_pattern(chips).iter().all(|&t| t == Trit::Zero));
            }
        }
    }

    #[test]
    fn test_pattern_encoder_refuses_what_it_cannot_hold() {
        let small = PatternEncoder::new(4);
        assert!(small.encode("z").is_none());
        for len in [13, 40, usize::MAX] {
            let p = PatternEncoder::new(len);
            let enc = p.encode("z\u{10FFFF}").unwrap();
            assert_eq!(p.decode(&enc).as_deref(), Some("z\u{10FFFF}"));
        }
        let cut = TernarySequence::from_i8(&[0, 1, 0]);
        assert!(small.decode(&cut).is_none());
        let carrier = TernarySequence::from_i8(&[0; 8]);
        assert!(small.stego_encode(&carrier, "A", &[0, 1, 2, 9]).is_none());
        assert!(small.stego_encode(&carrier, "A", &[0, 1, 2, 2]).is_none());
    }

    #[test]
    fn test_impossible_parameters_are_errors() {
        let carrier = TernarySequence::from_i8(&[0; 64]);
        let none = SpreadSpectrum::new(vec![], 4);
        assert!(none.encode(&carrier, &[1]).is_none());
        assert!(none.decode(&carrier, 1).is_none());
        let huge = SpreadSpectrum::new(vec![0], usize::MAX);
        assert!(huge.encode(&carrier, &[]).is_none());
        assert!(huge.decode(&carrier, 1).is_none());
        assert!(BitEmbedder::new(1).decode(&carrier, usize::MAX).is_none());
        let stat = StatisticalStego::new(usize::MAX);
        assert!(stat.encode(&carrier, &[1]).is_none());
        assert!(stat.decode(&carrier, usize::MAX).is_none());
        let empty = TernarySequence::new(vec![]);
        assert_eq!(CapacityAnalyzer::detect_anomaly(&empty), 0.0);
    }
}
