# ternary-steganography: Hide and extract data in ternary signal sequences

Bit embedding, pattern encoding, frequency modulation, statistical steganography, and spread-spectrum techniques for encoding binary data within sequences of ternary values (−1, 0, +1).

## Why This Exists

Ternary strategy signals can look like noise at a glance, which makes them a fun carrier for hidden data. These are teaching and watermarking techniques: anyone who counts the values can tell that data is there. This crate implements five steganographic techniques that embed arbitrary bytes into ternary sequences without changing the sequence length. You can use it for watermarking strategy outputs, embedding metadata in decision streams, or experimenting with side channels over ternary protocols.

## Core Concepts

- **Trit** — A ternary digit: `Neg` (−1), `Zero` (0), or `Pos` (+1). The fundamental unit of carrier data.
- **TernarySequence** — An ordered list of trits. The carrier medium for hidden data.
- **Bit embedding** — The simplest technique: each trit encodes one bit. `Pos` = 1, everything else = 0. Capacity: 1 bit per trit.
- **Pattern encoding** — Converts characters to base-3 digit sequences, then maps to trits. Can hide messages at arbitrary positions in the carrier.
- **Frequency modulation** — Encodes bytes by adjusting the ratio of Neg/Zero/Pos values within fixed-size windows. A window of N trits carries one of (N+1)(N+2)/2 values, so it takes 22 trits to hold any byte.
- **Statistical steganography** — Encodes bits by shifting the statistical balance of fixed-size blocks. Block has more Pos than Neg → bit 1; more Neg than Pos → bit 0.
- **Spread spectrum** — Encodes bits by multiplying a pseudo-random ternary pattern by +1 or −1. Decoding correlates with the same pattern. Tolerates some corruption.
- **Capacity analysis** — Estimate embeddable bytes and measure how uneven a sequence is.

## Quick Start

```toml
# Cargo.toml
[dependencies]
ternary-steganography = "0.2"
```

```rust
use ternary_steganography::*;

// Create a carrier sequence (24 trits = room for 3 bytes)
let carrier = TernarySequence::from_i8(&[0, 1, -1, 0, 1, -1, 0, 1,
                                          -1, 0, 1, -1, 0, 1, -1, 0,
                                          1, -1, 0, 1, -1, 0, 1, -1]);

// --- Bit embedding ---
let embedder = BitEmbedder::new(1);
let data = vec![0x48, 0x69]; // "Hi"
let encoded = embedder.encode(&carrier, &data).unwrap();
let decoded = embedder.decode(&encoded, 2).unwrap();
assert_eq!(decoded, data);

// --- Statistical steganography ---
let stego = StatisticalStego::new(4);
assert!(stego.encode(&carrier, &[0xAB]).is_none());
let decoded = stego.decode(&encoded, 1);
assert_eq!(decoded, None); // 24 trits are too few: one byte needs 32

let long = TernarySequence::from_i8(&[-1; 32]);
let encoded = stego.encode(&long, &[0xAB]).unwrap();
assert_eq!(stego.decode(&encoded, 1), Some(vec![0xAB]));

// --- Check for anomalies ---
let anomaly = CapacityAnalyzer::detect_anomaly(&encoded);
println!("Imbalance: {:.3} (0 = balanced, 1 = all one value)", anomaly);
```

## API Overview

| Type | What it is |
|---|---|
| `Trit` | Ternary digit: `Neg`, `Zero`, `Pos` |
| `TernarySequence` | Ordered trit list; the carrier medium |
| `BitEmbedder` | 1-bit-per-trit embedding |
| `PatternEncoder` | Base-3 character encoding at arbitrary positions |
| `FrequencyModulator` | Windowed frequency-ratio encoding |
| `StatisticalStego` | Block-statistics encoding |
| `SpreadSpectrum` | Key-based spread-spectrum encoding |
| `CapacityAnalyzer` | Capacity and anomaly detection utilities |

## How It Works

**Bit embedding.** Maps each bit to a trit: bit 1 → `Pos`, bit 0 → `Neg`. Overwrites carrier trits sequentially. Decoding reads trits back and maps `Pos` → 1, everything else → 0. Simple but leaves obvious statistical traces (no `Zero` values in the encoded region).

**Pattern encoding.** Converts each character's Unicode code point to base-3 digits (using `Trit::digit()` mapping: Neg=0, Zero=1, Pos=2). Packs `pattern_len` trits per character. `stego_encode` places the encoded trits at specific positions in the carrier, leaving the rest untouched.

**Frequency modulation.** Each byte maps to a window of trits. The counts of Neg and Pos in the window (Zero fills the rest) number the byte, so it reads back exactly. A window too short for a value returns `None`.

**Statistical steganography.** Divides the carrier into blocks of `block_size` trits. To encode bit 1, fills just over half of the block with `Pos`. To encode bit 0, with `Neg`. Decoding compares the fraction of Pos vs Neg. More robust than bit embedding because it doesn't change every trit.

**Spread spectrum.** Generates a pseudo-random ternary pattern from a key. To encode bit 1, the pattern is used as-is. For bit 0, each trit is negated (multiplied by −1). Decoding computes the dot product (correlation) between the received sequence and the pattern. Positive correlation → bit 1; negative → bit 0. Resistant to partial corruption because correlation integrates over the full chip sequence.

**Capacity analysis.** `max_bytes` estimates capacity based on technique and carrier length. `embedding_efficiency` computes bits per modified trit. `detect_anomaly` measures deviation from a uniform mix (⅓ each) and returns a score in [0, 1]. A high score means uneven, not necessarily hiding anything.

## Known Limitations

- **Bit embedding destroys the carrier.** Every trit in the encoded region becomes either `Pos` or `Neg`; `Zero` values are eliminated. This is trivially detectable by statistical analysis.
- **Frequency modulation is wide.** 22 trits per byte.
- **Pattern length.** `encode` returns `None` for a character that does not fit in `pattern_len` trits; 13 trits fit any `char`.
- **No authentication or encryption.** Hidden data is not encrypted. Anyone who knows the technique and parameters can extract it. Use external encryption before embedding if secrecy matters.
- **Spread spectrum capacity is low.** With chip rate 8, each bit requires 8 trits. One byte = 64 trits. For high-capacity needs, use bit embedding or statistical steganography.

## Use Cases

- **Strategy watermarking.** Embed an identifier in a ternary strategy output and read it back later. It is a label, not proof: anyone can write one.
- **Covert metadata in decision streams.** Hide timestamps, version numbers, or tags in the ternary signals of an agent's decisions without adding separate metadata fields.
- **Anomaly detection.** Use `CapacityAnalyzer::detect_anomaly` to see whether the mix of values in a stream has become uneven.

## Ecosystem Context

Consumes `TernarySequence` data that may originate from `ternary-replay` (recorded sequences) or `ternary-pipeline` (processed output). No direct dependencies on other ternary crates.

## See Also
- **ternary-codes** — related
- **ternary-hash** — related
- **ternary-compression** — related
- **ternary-entropy** — related
- **ternary-diff** — related

## Install

```toml
[dependencies]
ternary-steganography = "0.2"
```

The current release number is listed on crates.io (see crates.io).

## Version history

- **0.2.0** (see crates.io): Every decoder now returns what was encoded, or `None`.
- **0.1.0** (see crates.io): first release.

## License

MIT
