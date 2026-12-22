# fulmar-tls

The Sans-I/O TLS record layer of [fulmar](https://github.com/slatetrade/fulmar), on rustls 0.24.

**The crate is empty so far.** It will hold `RecordIo`, which turns received ciphertext into
plaintext inside the caller's buffer, and plaintext into records, without touching a socket.
Today it only re-exports `rustls` (feature `rustls`) and its `ring` and `aws-lc-rs` providers
(`tls-ring`, and `tls-aws-lc-rs` or its alias `tls`).

It is not published: a release waits for rustls 0.24 to be stable.
