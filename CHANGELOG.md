# Changelog

## 0.2.0

Every decoder now returns what was encoded, or `None`.

- `StatisticalStego` wrote only half a block, so ties decoded as 0.
- `FrequencyModulator` could not represent most bytes. It now numbers the count pairs and needs 22 trits for any byte; data encoded with 0.1 does not decode.
- `PatternEncoder` cut off high digits. `encode` and `decode` return `Option`.
- `SpreadSpectrum` panicked on an empty key.
- Breaking: `encode_byte`, `decode_byte` and the `decode` methods return `Option`.
- `detect_anomaly` now spans 0 to 1 and returns 0 for an empty sequence.
