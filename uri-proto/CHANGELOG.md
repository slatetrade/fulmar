# Changelog

## Unreleased

- Add `pct` for RFC 3986 percent-encoding and decoding (`EncodeSet` constants `UNRESERVED`, `USERINFO`, `PCHAR`, `PATH`, `QUERY`; `encoded_len`, `encode_into`, `encode` / `PercentEncode`, `encode_to_cow`; `decode` / `PercentDecode`, `decoded_len`, `decode_into`, `decode_to_vec`, `decode_utf8`; `DecodeError`, `DecodeErrorKind`, `DecodeIntoError`, `DecodeUtf8Error`; redacted `Debug` output on iterators and errors; heap helpers gated on `std` or `alloc`).
- Scaffold the `uri-proto` crate (`no_std`, no-alloc capable, zero-dependency, `#![forbid(unsafe_code)]`).
