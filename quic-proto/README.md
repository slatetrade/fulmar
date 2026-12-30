# quic-proto

Sans-I/O QUIC wire codec implementing RFC 9000, RFC 8999, and RFC 9221:

- Variable-length integers (RFC 9000 §16).
- Connection IDs (inline up to 20 octets for QUIC v1, borrowed up to 255 octets for Version Negotiation and unknown versions).
- Packet number encoding and decoding (RFC 9000 §17.1, Appendix A.2 and A.3).
- Two-step packet header decoding and encoding for Initial, 0-RTT, Handshake, Retry, Version Negotiation, and 1-RTT short headers, plus coalesced datagram iteration (RFC 9000 §12.2 and §17, RFC 8999 §5–§6).
- Frame decoding, validation, classification, and encoding for all RFC 9000 §19 frames and RFC 9221 `DATAGRAM` frames, with `PADDING` run merging and an infallible descending `ACK` range iterator.
- Transport parameter decoding and encoding for all RFC 9000 §18.2 parameters and RFC 9221 `max_datagram_frame_size`, with allocation-free duplicate detection, role checks, seeded ordering, and reserved parameter emission (RFC 9000 §18.1).
- Transport error codes (RFC 9000 §20.1, including `CRYPTO_ERROR` `0x0100..=0x01ff`).

The crate is `no_std`, allocation-free, `forbid(unsafe_code)`, and link-checked panic-free.
