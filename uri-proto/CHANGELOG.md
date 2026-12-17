# Changelog

## Unreleased

- Add HTTP(S)/WS(S) endpoint parsing and prefix-preserving path joining (`Scheme`, `DefaultPort`, `Endpoint`, `RequestTarget`, `BaseEndpoint`, `Joined`, `EndpointError`, `EndpointErrorKind`, `JoinError`, `JoinErrorKind`), including RFC 3986 §6.2.3 default-port `Host` headers, non-allocating `write_into`, heap-gated `RequestTarget::to_cow` (`std`, `alloc`, or `no-atomic`), encoded-slash/backslash and semicolon dot-segment rejection on `BaseEndpoint::join`, and redacted `Debug` output.
- Add `pct` for RFC 3986 percent-encoding and decoding (`EncodeSet` constants `UNRESERVED`, `USERINFO`, `PCHAR`, `PATH`, `QUERY`; `encoded_len`, `encode_into`, `encode` / `PercentEncode`, `encode_to_cow`; `decode` / `PercentDecode`, `decoded_len`, `decode_into`, `decode_to_vec`, `decode_utf8`; `DecodeError`, `DecodeErrorKind`, `DecodeIntoError`, `DecodeUtf8Error`; redacted `Debug` output on iterators and errors; heap helpers gated on `std`, `alloc` or `no-atomic`).
- Scaffold the `uri-proto` crate (`no_std`, no-alloc capable, zero-dependency, `#![forbid(unsafe_code)]`).
