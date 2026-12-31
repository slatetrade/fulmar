<div align="center">

<h1>formdata-proto</h1>

[![GitHub][github-badge]][github-url]
[![Crates.io][crates-badge]][crates-url]
[![Docs.rs][docs-badge]][docs-url]
[![CI][ci-badge]][ci-url]
[![Coverage][codecov-badge]][codecov-url]
[![License][license-badge]][license-url]

**Sans-I/O `multipart/form-data` reader (RFC 7578).**

An incremental, heap-free stream of parts and their bytes under limits the caller sets — `no_std`, no-alloc capable, panic-free.

</div>

---

## What it is

`formdata-proto` reads a `multipart/form-data` body without owning a socket, a
thread, a clock or a buffer for the payload. It is built on the incremental
RFC 2046 framer in `http-semantics`, adds RFC 7578's reading of each part head
(`name`, `filename`, `Content-Type`, `Content-Transfer-Encoding`), and stops
with a typed error at the first limit the caller's `Limits` sets: the number of
parts, the bytes of one part head, and the bytes of the whole body.

A part's payload is never copied: it comes out as the slices of the caller's
input that the framer yields. Apart from the scratch that part heads are kept in
when the caller's inputs are separate buffers, the reader holds a small fixed
state and nothing that grows with the body.

## What it does not do

- It reads `multipart/form-data` bodies only; it does not encode or serialize
  multipart forms.
- It owns no sockets, files, clocks, threads, or async runtime.
- It does not decode `Content-Transfer-Encoding`, does not parse arbitrary
  extension headers beyond `Content-Disposition`, `Content-Type`, and
  `Content-Transfer-Encoding`, and does not sanitize untrusted filenames for
  filesystem paths or response headers.
- It is an origin parser, not a proxy or WAF filter in front of a different
  downstream multipart parser.

## What it reads

**The form.** A reader is built from the request's `Content-Type` value, or
from a bare boundary when there is no HTTP field to read. It yields each part
in the order the parts arrive, and parts that share a name come out one by one,
never coalesced. A body whose one delimiter line is its close-delimiter line
yields the end of the form and no part, because an empty HTML form submits
exactly that. The preamble and the epilogue are discarded, and nothing after
the close-delimiter line is read, although the limit on the body's length
still counts it.

**The `Content-Type`.** It is read with RFC 9110 §8.3.1's grammar, because it
is the message's own HTTP field. Its type and subtype must be `multipart` and
`form-data`, compared ASCII case-insensitively, and every parameter but the
boundary is ignored. The `boundary` parameter counts together with every
starred spelling of it as one group: two members of the group are refused
whatever their values, and a starred member alone is no boundary. A quoted
boundary has its escapes undone, and the boundary that results is at most 70
bytes.

**The head of a part.** Only three fields are read, and any other field is
skipped, as RFC 7578 §4.8 asks:

- `Content-Disposition`, whose type must be `form-data`, with its `name` and
  `filename` parameters. A `name*` is read as RFC 8187's `ext-value`, in UTF-8
  only. A group of `name` or of `filename` holds one member, so `name` beside
  `name*` is refused. The one exception is a `filename` beside a `filename*`,
  which .NET's `MultipartFormDataContent` writes on every file part. The
  `filename*` is read as a `name*` is, and the pair is read only in the
  spelling .NET writes, which every reader following RFC 8187 and RFC 7578
  reads alike: `filename` first, with `filename*` the parameter straight
  behind it, both names in lowercase with no OWS around their `=`, `;` or the
  end of the field straight behind each value, a non-empty `filename` of
  printable ASCII with no `%`, no backslash and no `/`, and a `filename*` with
  no language, as in `utf-8''`, whose value holds only RFC 8187 `attr-char`
  bytes and `%XX` escapes and decodes to exactly the `filename`'s bytes. The
  filename is then the `filename`. Any other pair is refused, so a .NET
  filename that holds a `%`, a backslash or a character outside US-ASCII is
  refused. A reader that decodes `filename*` against RFC 8187, such as Netty,
  which reads `+` as a space, can still see another name, and a lone
  `filename*` or continuation, which gives no filename here, is a filename to
  Go. So a deployment that forwards the body should pass on the filename this
  crate reports. `Limits::with_refuse_extended_filename(true)` narrows what it
  forwards: every `filename*` and every continuation is then refused, alone or
  in a pair, and a lone `filename` is the only member of the group left. The
  other differences between readers, which `DispositionValue` lists, remain.
- `Content-Type`, read in RFC 2045 §5.1's grammar, because a part head is a
  MIME header block. It is absent, parsed into a media type, or unreadable and
  kept as sent. An unreadable value never refuses the part.
- `Content-Transfer-Encoding`, which RFC 7578 §4.7 deprecates. It is surfaced
  as sent, never checked and never decoded.

Every line of a head is walked before any value is interpreted, and the first
line with a fault answers. A bare CR or LF inside a line, a folded line of a
field the reader interprets, a line with no valid field name, and a second line
of one of the three fields are each refused with a named error.

**Names and filenames, in two views.** The raw view is the value as sent. The
decoded view undoes what the deployed encoders write: the percent escapes of
the WHATWG form encoder and of curl, the backslash escapes of Go and of
reqwest for a filename, and the escapes of a `name*`. It is read as chunks
borrowed from the raw bytes with no copy, copied into a caller's buffer that is
refused when too short, or, on the heap tiers, handed over as a `Cow` that
borrows when the value holds no escape. A few cases decode to something other
than what the sender meant, and the crate's documentation lists them, with the
differences from other readers that are known to remain.

**A filename is the sender's, and it is untrusted.** Neither view strips a
directory path, and a decoded view can hold a NUL, a CR or an LF. Echoing one
into a header, or using one as a path, takes the caller's own checks.

**The origin's parser, not a filter's.** Readers of `multipart/form-data`
disagree about some bodies. This reader is written to be the parser of the
origin that acts on a form, so a filter in front of another parser should not
rely on it to read a body as that parser does.

## The events

A cursor over one input yields, for each part, a `Part` with its head read,
any number of `Data` pieces, and a `PartEnd`, and then one `End` for the form.
A `Data` piece is a slice of the caller's input, or, under the discontiguous
feed, of the framer's own copy of its delimiter for the bytes it held across
the end of an input. It is never empty, and where one input ended and the next
began is not part of the content, so adjacent pieces are joined to have a
part's content whole.

The cursor is not an `Iterator`, because each event borrows the cursor. It
borrows the reader and the input until it is dropped, so each cursor is dropped
before the next call on the reader. Every error is terminal: the cursor that
yields one, and every later cursor, yields nothing more.

## The two feeds

One state machine reads the body, and two feeds differ only in how a caller
keeps what straddles the end of an input. Both yield the same events once
adjacent `Data` pieces are joined, however the body is cut into inputs.

**The contiguous feed** is for a caller that keeps its input in one buffer: a
whole body, or a buffer that grows as the transport delivers.
`from_content_type` and `from_boundary` build it, and the reader needs no
scratch. A part head, or bytes that may yet begin a delimiter, that run past the
end of an input are left unconsumed. The cursor's `Events::consumed` says where
they start, and the caller offers them again at the front of its next input. The
buffer has to hold the larger of two things: a whole part head and its blank
line, or a whole delimiter, which is the boundary's length plus 4 bytes and so
at most 74. A smaller buffer can stall with nothing consumed.

**The discontiguous feed** is for a caller whose inputs are separate buffers,
such as the chunks of a chunked body. `from_content_type_with_scratch` and
`from_boundary_with_scratch` build it. The reader owns a scratch, copies each
part head into it, and hands the head out from there once its blank line has
arrived. The scratch has to be at least as long as `max_part_head_bytes`, and a
shorter one is refused when the reader is built. It can be an array on every
tier, a `Box<[u8]>` or a `Vec<u8>` on the heap tiers, or a borrowed `&mut [u8]`,
and `into_scratch` gives it back for the next body. Each input is consumed whole
once the cursor has answered `None`, so nothing is offered again. Because the
reader owns its scratch, an embedder holds the reader and its storage as one
ordinary field, with no self-reference and no `unsafe`.

Neither feed copies payload. Part heads are copied into the scratch under the
discontiguous feed, and the boundary is copied once into the framer's own
delimiter under both.

## The end of the body

`finish` says the body has ended. A body may end on its close-delimiter line,
with no CRLF behind it, because the CRLF before an epilogue is optional, and
`finish` proves that line. A body that ends anywhere else is refused as
unterminated.

## The limits

`Limits` holds three ceilings, and a form that passes one ends in a typed,
terminal error, with no event yielded for a byte past the limit.

- `max_parts` counts every part. The part one over the limit is refused
  whatever its fields say, and no `Part` is yielded for it. The default is 256.
- `max_part_head_bytes` bounds each part head, in both feeds. A longer head is
  refused, never truncated. The default is 2048 bytes, which admits a head
  that carries a 255-byte name and a 255-byte filename, each written as percent
  escapes that triple it, together with the rest of the head.
- `max_total_bytes` bounds every byte the reader consumes: the preamble, every
  part, the padding runs and the epilogue. It is a `u64`, because a body can be
  longer than a 32-bit `usize`. The default is 1 GiB.
- `refuse_extended_filename` refuses every `filename*`, and every RFC 2231
  continuation such as `filename*0`, alone or beside another member, with
  `ExtendedFilename`, as soon as its name is read. The default is `false`,
  which admits .NET's exact template pair and skips a lone starred member as
  no filename; set it to `true` on a gateway that forwards raw multipart
  bodies to another parser. Two plain `filename` parameters are
  `RepeatedFilename` either way.

The defaults are sized for a form of 64 files and their text fields within a
1 GiB body. Zero is a limit, and never the spelling of no limit: a
`max_parts` of 0 refuses the first part, a `max_part_head_bytes` of 0 admits
only an empty head, and a `max_total_bytes` of 0 refuses any non-empty feed. A
caller who wants no limit passes `usize::MAX` or `u64::MAX`. For
`max_part_head_bytes` that holds under the contiguous feed only, where the
caller's buffer must still hold the whole head: a discontiguous reader built
with `usize::MAX` is refused with `Framing(ScratchTooShort)`.

The count of consumed bytes is exact whenever a cursor is dropped, after any
event or none, and a cursor that is leaked is never settled and stays charged
for everything its feed handed the framer: the limit may then fire early and
never late. An input that the limit cuts ends its cursor in the length error,
and no byte of it is offered again.

## A nested `multipart/mixed` part

RFC 7578 §4.3 deprecates sending the files of one field nested inside a single
`multipart/mixed` part, and asks a reader meant for wide use to read them
still. The reader gives such a part's content as ordinary `Data`, and the
caller reads it with a second reader, in four steps:

1. The part's `Content-Type` is parsed, with the type `multipart` and the
   subtype `mixed`. `read_boundary` reads the inner boundary out of that media
   type.
2. The inner reader is built from that boundary with
   `from_boundary_with_scratch`, the nested flavour of part, and a scratch of
   its own, so the embedder holds it beside the outer reader as a second field.
3. Each `Data` piece of the part is fed to the inner reader.
4. At the part's `PartEnd`, the inner reader's `finish` is called.

Two steps are traps. The part's content stops before the CRLF of the outer
delimiter, so the inner close-delimiter line ends where the inner body does,
with no CRLF behind it. Only the end of the body proves such a line, so a
caller that waits for the inner `End` before it calls `finish` never sees it.
And the inner reader takes the discontiguous feed, because the part's content
comes as pieces that are not one buffer: each `Data` borrows its own input, or
the outer framer's copy of its delimiter. A reader built with `from_boundary`
needs its input in one buffer, and the API cannot stop a caller from building
the inner reader that way.

In the nested flavour the part's `Content-Disposition` is optional, its type is
not compared, and its name is optional, while everything else about reading a
head applies unchanged. A nested media type whose value ends in a semicolon is
unreadable in RFC 2045's grammar, and a caller can still read that raw value
with `media_type` in `http-semantics`, which reads RFC 9110's grammar, and hand
the media type it gives to `read_boundary`.

## Feature flags

| Feature | Default | Enables |
|---------|:-------:|---------|
| `std` | yes | the standard library, and the heap-tier API |
| `alloc` | | the heap-tier API without `std` |
| `no-atomic` | | the heap tier for cores without native atomic CAS |

Each tier is forwarded to `http-semantics`. The bare tier, built with
`--no-default-features`, is `no_std` and needs no allocator, and everything
described above is on it except one method. The heap tiers add that method,
`to_decoded`, which hands a name or a filename over as a `Cow`. The conversion
allocates, and a failed allocation runs the global allocation-error handler,
which is a caveat on the panic-free claim that is confined to that one method.
Reading a decoded view into a caller's buffer, or as chunks, allocates nothing
on any tier.

Panic-freedom is held by a crate-wide lint wall and by a release-mode link-time
proof over the reader on both feeds, which `to_decoded` and the `Display` impls
of the errors are outside.

[github-badge]: https://img.shields.io/badge/github-slatetrade%2Ffulmar-1E3A5F?style=flat-square&logo=github&logoColor=38BDF8&labelColor=0E1520
[crates-badge]: https://img.shields.io/crates/v/formdata-proto?style=flat-square&logo=rust&logoColor=38BDF8&label=crates.io&labelColor=0E1520&color=0EA5E9
[docs-badge]: https://img.shields.io/docsrs/formdata-proto?style=flat-square&logo=docsdotrs&logoColor=38BDF8&label=docs.rs&labelColor=0E1520&color=0284C7
[ci-badge]: https://img.shields.io/github/actions/workflow/status/slatetrade/fulmar/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=38BDF8&label=ci&labelColor=0E1520
[codecov-badge]: https://img.shields.io/codecov/c/github/slatetrade/fulmar?style=flat-square&logo=codecov&logoColor=2DD4BF&label=coverage&labelColor=0E1520
[license-badge]: https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-2E425B?style=flat-square&labelColor=0E1520

[github-url]: https://github.com/slatetrade/fulmar
[crates-url]: https://crates.io/crates/formdata-proto
[docs-url]: https://docs.rs/formdata-proto
[ci-url]: https://github.com/slatetrade/fulmar/actions/workflows/ci.yml
[codecov-url]: https://app.codecov.io/gh/slatetrade/fulmar
[license-url]: https://github.com/slatetrade/fulmar#license
