use super::*;

#[test]
fn qvalue_accepts_exactly_what_the_abnf_spells() {
  // `qvalue = ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] )`
  assert_eq!(parse_qvalue(b"0"), Some(Weight::ZERO));
  assert_eq!(parse_qvalue(b"1"), Some(Weight::ONE));
  assert_eq!(parse_qvalue(b"0.5"), Some(Weight(500)));
  assert_eq!(parse_qvalue(b"0.05"), Some(Weight(50)));
  assert_eq!(parse_qvalue(b"0.005"), Some(Weight(5)));
  assert_eq!(parse_qvalue(b"0.001"), Some(Weight(1)));
  assert_eq!(parse_qvalue(b"1.000"), Some(Weight::ONE));
  // `[ "." 0*3DIGIT ]` admits ZERO digits after the dot.
  assert_eq!(parse_qvalue(b"0."), Some(Weight::ZERO));
  assert_eq!(parse_qvalue(b"1."), Some(Weight::ONE));
}

#[test]
fn qvalue_refuses_what_the_abnf_does_not_spell() {
  for bad in [
    b"1.001".as_slice(), // 1 admits only zeros after the dot
    b"1.5",
    b"1.0000", // 0*3("0") is at most three, even all zero
    b"0.5000", // 0*3DIGIT is at most three
    b".5",     // no leading digit
    b"00.5",
    b"2",
    b"",
    b"blah",
    b"0,5",
    b"-0.5",
    b"0.5 ",
  ] {
    assert_eq!(parse_qvalue(bad), None, "{:?} is not a qvalue", bad);
  }
}

#[test]
fn weight_orders_as_the_rfc_says_it_does() {
  // RFC 9110 §12.4.2: "0.001 is the least preferred and 1 is the most
  // preferred".
  assert!(Weight::ZERO < Weight(1));
  assert!(Weight(1) < Weight(500));
  assert!(Weight(500) < Weight::ONE);
  assert_eq!(Weight::ONE.thousandths(), 1000);
  assert_eq!(Weight::ZERO.thousandths(), 0);
}

#[test]
fn a_media_type_parses_to_its_two_tokens_and_its_parameters() {
  let m = media_type(b"application/graphql-response+json;charset=utf-8").expect("valid");
  assert_eq!(m.ty(), "application");
  assert_eq!(m.subtype(), "graphql-response+json");
  let mut params = m.params();
  assert!(matches!(
    params.next().expect("one").expect("well formed"),
    (b"charset", ParamValue::Token(b"utf-8"))
  ));
  assert!(params.next().is_none());
}

#[test]
fn content_type_refuses_a_comma_outside_a_quoted_string() {
  // RFC 9110 §8.3 warns that recovering from a doubled Content-Type by
  // taking "the last syntactically valid member of the list" causes
  // "potential interoperability and security issues"; refusal cannot diverge.
  assert_eq!(
    media_type(b"text/plain, text/html").unwrap_err(),
    MediaError::NotASingleton
  );
  // A trailing comma too: member-counting would call this singular, because
  // §5.6.1.2 has the walk skip empty elements.
  assert_eq!(
    media_type(b"text/plain,").unwrap_err(),
    MediaError::NotASingleton
  );
  // Inside a quoted-string the comma is data.
  let m = media_type(b"multipart/form-data;boundary=\"a,b\"").expect("valid");
  assert_eq!(m.subtype(), "form-data");
}

// The comma a DQUOTE hides from that check is a comma the walk behind it does
// not hide. RFC 9110 §5.6.6 admits a quoted-string only at the first byte of a
// `parameter-value`, and in `p=x"y,z"` that value already took the `token`
// alternative — so the DQUOTE opens nothing, the comma is §5.6.1.2's separator,
// and this value names two members. Reported as the singleton violation §8.3
// warns about rather than as a parameter fault, because the singleton is what
// it violates first.
#[test]
fn content_type_refuses_a_comma_no_quoted_string_admits() {
  assert_eq!(
    media_type(b"text/plain;p=x\"y,z\"").unwrap_err(),
    MediaError::NotASingleton
  );
  // The same where the DQUOTE stands behind a value that already closed: those
  // bytes derive nothing, so nothing in them opens a string either.
  assert_eq!(
    media_type(b"text/plain;p=\"a\"junk,z").unwrap_err(),
    MediaError::NotASingleton
  );
  // One repetition further out the answer is the parameter fault instead, and
  // for a reason this check states rather than works around. `p x` is no
  // `parameter` under RFC 9110 §5.6.6, so `parameters` has failed to derive
  // when the `q=` behind it is reached — and `q=` puts a DQUOTE at the one
  // position §5.6.6 admits a `quoted-string` at, whose string COVERS the comma
  // inside `"a,b"`. Read raw the member ends at that comma; read with the
  // string open it ends behind the close. Two answers, and no rule to pick
  // between them. A comma that may not be there is no evidence of a list, so
  // this reports the violation the value certainly does have. The walk behind
  // this check reads it the same way, which is the whole reason both ask
  // `member_end`.
  assert_eq!(
    media_type(b"text/plain;p x;q=\"a,b\"").unwrap_err(),
    MediaError::Parameters(ListError::NotAToken)
  );
  // And with the same `q` parameter behind a comma the walk CAN vouch for, the
  // singleton violation is reported again: nothing between `p x` and the comma
  // in front of `text/html` opens a string under either reading, so both end
  // the member at that comma.
  assert_eq!(
    media_type(b"text/plain;p x, text/html;q=\"a,b\"").unwrap_err(),
    MediaError::NotASingleton
  );
  // With no comma to find, the same refusal is reported as what it is.
  assert_eq!(
    media_type(b"text/plain;p x;q=z").unwrap_err(),
    MediaError::Parameters(ListError::NotAToken)
  );
  // And a value that runs on past its close, with no comma anywhere, is still
  // the parameter fault it always was.
  assert_eq!(
    media_type(b"text/plain;p=\"a\"junk").unwrap_err(),
    MediaError::Parameters(ListError::NotAToken)
  );
}

#[test]
fn a_parameter_named_q_is_ordinary_in_a_content_type() {
  // Content-Type has no weight grammar: §12.4.2's q is a content-negotiation
  // feature and §12.5.1's recipient SHOULD is Accept's. So this is a valid
  // media type with an oddly named parameter.
  let m = media_type(b"text/html;q=blah").expect("valid");
  assert_eq!(m.ty(), "text");
  assert!(matches!(
    m.params().next().expect("one").expect("well formed"),
    (b"q", ParamValue::Token(b"blah"))
  ));
}

#[test]
fn media_type_refuses_what_is_not_type_solidus_subtype() {
  for bad in [
    b"application".as_slice(), // no solidus
    b"/json",                  // empty type
    b"application/",           // empty subtype
    // Pinned as the shortest input's own answer, not as coverage of a
    // distinct path: under the natural mutation of the code this guards,
    // `/json` above already fails first, so this row's own assertion never
    // fires alone.
    b"/",                 // both halves empty at once
    b"appli cation/json", // space is not a tchar
    b"application/js/on", // two solidi: the second is not a tchar
  ] {
    assert_eq!(
      media_type(bad).unwrap_err(),
      MediaError::NotAMediaType,
      "{:?}",
      bad
    );
  }
}

#[test]
fn a_valueless_parameter_is_refused_by_the_media_grammar() {
  assert_eq!(
    media_type(b"text/html;charset").unwrap_err(),
    MediaError::ValuelessParameter
  );
}

// RFC 9110 §8.3.1's `media-type = type "/" subtype parameters` inherits
// §5.6.6's brackets — `parameters = *( OWS ";" OWS [ parameter ] )` — so a `;`
// that introduces nothing states no parameter and violates nothing. §10.1.4's
// `transfer-coding = token *( OWS ";" OWS transfer-parameter )` brackets
// nothing and refuses the same bytes; `MEDIA_PARAMETERS` is what keeps this
// module on the production §8.3.1 actually gives it, and this is the half of
// that constant a `BWS` test cannot reach.
#[test]
fn an_empty_parameter_slot_is_admitted_by_the_media_grammar() {
  for value in [b"text/plain;".as_slice(), b"text/plain; ", b"text/plain;;"] {
    let m = media_type(value).expect("§5.6.6 brackets its slot");
    assert_eq!(m.ty(), "text", "{value:?}");
    assert_eq!(m.subtype(), "plain", "{value:?}");
    assert!(m.params().next().is_none(), "{value:?}");
  }

  for value in [
    b"text/plain;;charset=utf-8".as_slice(),
    b"text/plain;charset=utf-8;",
    b"text/plain; ;charset=utf-8",
  ] {
    let m = media_type(value).expect("§5.6.6 brackets its slot");
    let mut params = m.params();
    assert!(
      matches!(
        params.next().expect("one").expect("well formed"),
        (b"charset", ParamValue::Token(b"utf-8"))
      ),
      "{value:?}"
    );
    assert!(params.next().is_none(), "{value:?}");
  }
}

// The same constant, at the entrance RFC 9110 §5.2's join opens. `accept` takes
// the field's LINES, so a range's parameters may be read on a line after the one
// it began on — and they are read there under `MEDIA_PARAMETERS` too, which is
// what keeps the empty slot §8.3.1 inherits admitted and the whitespace §5.6.6
// refuses around its `=` refused, on both sides of the join.
//
// Every row here already answered `Err`; what moves is WHICH error. A range
// whose parameters are malformed under §5.6.6 must not be reported as
// `ValueSpansFieldLines`, which names a value that is well formed and merely
// not one contiguous slice.
#[test]
fn a_range_parameter_behind_the_join_is_read_under_the_media_production() {
  // RFC 9110 §5.6.6 brackets its slot, so the empty one states no parameter and
  // the only thing to report is the value that is not contiguous.
  let empty_slot: [&[u8]; 2] = [b"text/plain;p=\"a", b"\";;q=0.5"];
  assert_eq!(
    accept(empty_slot).next().expect("a range").unwrap_err(),
    MediaError::ValueSpansFieldLines
  );

  // "Parameters do not allow whitespace (not even `bad` whitespace) around the
  // `=` character." (RFC 9110 §5.6.6) — behind the join as in front of it.
  let bws: [&[u8]; 2] = [b"text/plain;p=\"a", b"\";q = 0.5"];
  assert_eq!(
    accept(bws).next().expect("a range").unwrap_err(),
    MediaError::Parameters(ListError::NotAToken)
  );

  // RFC 9110 §5.6.6's `parameter-value = ( token / quoted-string )` takes one
  // alternative WHOLE.
  let trailing: [&[u8]; 2] = [b"text/plain;p=\"a", b"\";q=\"0.5\"j"];
  assert_eq!(
    accept(trailing).next().expect("a range").unwrap_err(),
    MediaError::Parameters(ListError::NotAToken)
  );

  // RFC 9110 §5.6.4's string is asked of the whole value, and this one has no
  // closing DQUOTE anywhere in it.
  let unterminated: [&[u8]; 2] = [b"text/plain;p=\"a", b"\";q=\"0"];
  assert_eq!(
    accept(unterminated).next().expect("a range").unwrap_err(),
    MediaError::Parameters(ListError::UnterminatedQuotedString)
  );

  // A parameter with no value at all. RFC 9110 §5.6.6's
  // `parameter = parameter-name "=" parameter-value` requires the `=`, and this
  // module says so to the walk — `MEDIA_VALUELESS` — rather than over the pairs
  // the walk hands back, because behind the join there are no pairs to say it
  // over. So the answer is the one `text/plain;charset` earns on one field line
  // and not the `ValueSpansFieldLines` that had stood in for it.
  let valueless: [&[u8]; 2] = [b"text/plain;p=\"a", b"\";q"];
  assert_eq!(
    accept(valueless).next().expect("a range").unwrap_err(),
    MediaError::ValuelessParameter
  );
  assert_eq!(
    media_type(b"text/plain;charset").unwrap_err(),
    MediaError::ValuelessParameter
  );

  // And the value with nothing wrong in it still reads as the one thing it is:
  // a range whose parameter is not one contiguous slice.
  let clean: [&[u8]; 2] = [b"text/plain;p=\"a", b"\";q=0.5"];
  assert_eq!(
    accept(clean).next().expect("a range").unwrap_err(),
    MediaError::ValueSpansFieldLines
  );
}

#[test]
fn a_literal_asterisk_type_parses_and_matches_nothing_real() {
  // `*` is a tchar, so `*/json` reaches the grammar through the
  // `type "/" subtype` alternative with the literal type `*`.
  let m = media_type(b"*/json").expect("valid");
  assert_eq!(m.ty(), "*");
  assert_eq!(m.subtype(), "json");
}

#[test]
fn a_range_yields_its_shape_its_weight_and_its_parameters() {
  let mut it = accept([b"text/html;level=3;q=0.7".as_slice()]);
  let r = it.next().expect("one").expect("valid");
  assert_eq!(r.ty(), Some("text"));
  assert_eq!(r.subtype(), Some("html"));
  assert_eq!(r.weight(), Weight(700));
  let mut params = r.params();
  assert!(matches!(
    params.next().expect("one").expect("well formed"),
    (b"level", ParamValue::Token(b"3"))
  ));
  assert!(
    params.next().is_none(),
    "q is weight, not a range parameter"
  );
}

#[test]
fn a_literal_asterisk_type_matches_nothing_real_in_a_range_too() {
  // §12.5.1 names exactly two wildcard SHAPES — "*/*" and "type/*"
  // (quoted in full on `MediaRange::ty`'s doc). `*` reached through the third
  // alternative, `type "/" subtype`, is an ordinary token, not a wildcard:
  // `*/json` must report `ty() == Some("*")`, never collapse to `None`. An
  // earlier draft of this design conflated the two and let `*/json` match
  // every candidate; `weight_for` is built directly on this staying false.
  let r = accept([b"*/json".as_slice()])
    .next()
    .expect("one")
    .expect("valid");
  assert_eq!(r.ty(), Some("*"));
  assert_eq!(r.subtype(), Some("json"));
}

#[test]
fn a_missing_q_defaults_to_one() {
  let r = accept([b"text/html".as_slice()])
    .next()
    .expect("one")
    .expect("valid");
  assert_eq!(r.weight(), Weight::ONE);
}

#[test]
fn two_q_parameters_are_both_weight_and_the_last_one_wins() {
  let r = accept([b"text/html;q=0.5;q=0.7".as_slice()])
    .next()
    .expect("one")
    .expect("valid");
  assert_eq!(r.weight(), Weight(700));
  assert_eq!(r.params().count(), 0, "neither q reaches params()");
}

#[test]
fn a_q_that_is_not_a_qvalue_ends_the_walk() {
  for bad in [
    b"text/html;q=blah".as_slice(),
    b"text/html;q=1.5",
    b"text/html;q=0.5000",
  ] {
    assert_eq!(
      accept([bad]).next().expect("one").unwrap_err(),
      MediaError::BadWeight,
      "{:?}",
      bad
    );
  }
}

#[test]
fn the_walk_stops_at_the_first_faulting_member() {
  let mut it = accept([b"text/html, not-a-media-type, text/plain".as_slice()]);
  assert!(it.next().expect("first").is_ok());
  assert_eq!(
    it.next().expect("one").unwrap_err(),
    MediaError::NotAMediaType
  );
  assert!(it.next().is_none(), "later members are unreachable");
}

#[test]
fn a_fault_found_reading_the_member_stops_the_walk_too() {
  // The OTHER half of the rule above, and the half that has to be latched
  // here. The list walk stops itself only when a member's own boundaries are
  // unresolved; every fault below is found AFTER it handed over a delimited
  // member, so it is ready with the next one and would go on yielding.
  //
  // Each fixture pairs a faulting first member with a perfectly good second,
  // so a walk that failed to latch would answer `Some(Ok(text/html))` where
  // this asserts `None`.
  for (field, want) in [
    (
      b"text/plain;q=bogus, text/html".as_slice(),
      MediaError::BadWeight,
    ),
    // The `q` that decides is the LAST one (§12.5.1), so the fault can be
    // behind a `q` that already parsed.
    (
      b"text/plain;q=1;q=nope, text/html".as_slice(),
      MediaError::BadWeight,
    ),
    (
      b"text/plain;charset, text/html".as_slice(),
      MediaError::ValuelessParameter,
    ),
    // `NotAMediaType` is the one kind with no unlatched route: `accept` hands
    // the walker `is_media_name`, which already requires the solidus, so the
    // name check inside `range_from` cannot fail on a member the walker
    // admitted. It reaches a caller only as the walker's own `NotAToken`,
    // latched there — asserted here so the contract is pinned for every
    // variant `accept` documents, whichever latch answers for it.
    (
      b"text/plain;q=0.5, not-a-media-type, text/html".as_slice(),
      MediaError::NotAMediaType,
    ),
  ] {
    let mut it = accept([field]);
    let mut item = it.next();
    // Walk to the fault: the `NotAMediaType` fixture opens with a good member.
    while matches!(item, Some(Ok(_))) {
      item = it.next();
    }
    assert_eq!(item.expect("one").unwrap_err(), want, "{field:?}");
    assert!(
      it.next().is_none(),
      "{field:?}: later members are unreachable"
    );
    // Latched, not merely exhausted — an `Iterator` that answered `None` is
    // free to answer `Some` again, and this one must not.
    assert!(it.next().is_none(), "{field:?}: the stop is latched");
  }
}

#[test]
fn a_value_spanning_the_join_stops_the_walk_too() {
  // The fourth kind, which needs two field lines to reach. §5.2 joins them
  // with a comma that falls INSIDE the quoted-string, so the value is well
  // formed, is not one contiguous slice, and is reported by the parameter walk
  // inside `range_from` — with the list walk none the wiser.
  let mut it = accept([
    b"text/html;boundary=\"a".as_slice(),
    b"b\", text/plain".as_slice(),
  ]);
  assert_eq!(
    it.next().expect("one").unwrap_err(),
    MediaError::ValueSpansFieldLines
  );
  assert!(it.next().is_none(), "later members are unreachable");
  assert!(it.next().is_none(), "the stop is latched");
}

#[test]
fn an_empty_accept_value_yields_no_ranges() {
  assert!(accept([b"".as_slice()]).next().is_none());
}

#[test]
fn a_value_spanning_the_join_is_lifted_to_its_own_variant() {
  // The minimal case behind the latch test above: no trailing member, so this
  // isolates whether the span itself is lifted to its own variant rather than
  // nested inside `Parameters`.
  let mut it = accept([b"text/html;boundary=\"a".as_slice(), b"b\"".as_slice()]);
  assert_eq!(
    it.next().expect("one").unwrap_err(),
    MediaError::ValueSpansFieldLines
  );
}

#[test]
fn a_valueless_parameter_is_refused_in_a_range_too() {
  assert_eq!(
    accept([b"text/html;charset".as_slice()])
      .next()
      .expect("one")
      .unwrap_err(),
    MediaError::ValuelessParameter
  );
}

#[test]
fn a_valueless_q_is_a_grammar_fault_not_a_bad_weight() {
  // A bare `q` fails §5.6.6's `parameter` grammar outright — there is no
  // value to be a bad `qvalue`, so the walk never reaches §12.5.1's weight
  // question at all. This pins the ordering: the valueless check runs before
  // the `q`-name check.
  assert_eq!(
    accept([b"text/html;q".as_slice()])
      .next()
      .expect("one")
      .unwrap_err(),
    MediaError::ValuelessParameter
  );
  // A valueless parameter that is NOT `q`, alongside a well-formed `q`:
  // this is "refuses valueless", not "refuses anything near a `q`".
  assert_eq!(
    accept([b"text/html;charset;q=0.5".as_slice()])
      .next()
      .expect("one")
      .unwrap_err(),
    MediaError::ValuelessParameter
  );
}

/// RFC 9110 §12.5.1's worked example.
const TABLE_5_FIELD: &[u8] = b"text/*;q=0.3, text/plain;q=0.7, text/plain;format=flowed, \
    text/plain;format=fixed;q=0.4, */*;q=0.5";

#[test]
fn rfc_9110_table_5() {
  // The last row is `0.3`, NOT the `0.7` §12.5.1 prints: verified erratum 7138
  // corrects it, a leftover from RFC 7231's version of the example. The
  // section's own rules give the same answer independently —
  // `text/html;level=3` matches only `text/*;q=0.3` and `*/*;q=0.5`, and
  // `text/*` is the more specific shape.
  for (candidate, expected) in [
    (b"text/plain;format=flowed".as_slice(), 1000),
    (b"text/plain", 700),
    (b"text/html", 300),
    (b"image/jpeg", 500),
    (b"text/plain;format=fixed", 400),
    (b"text/html;level=3", 300),
  ] {
    let m = media_type(candidate).expect("valid candidate");
    assert_eq!(
      weight_for(&m, [TABLE_5_FIELD]),
      Ok(Weight(expected)),
      "{:?}",
      candidate
    );
  }
}

#[test]
fn rfc_7231_table_is_reproduced_too() {
  // A second worked example, richer in parameterised ranges than RFC 9110's.
  // `text/html;level=3` is 0.7 HERE and 0.3 in RFC 9110's, because the fields
  // differ — this is the row erratum 7138 traces.
  const FIELD: &[u8] = b"text/*;q=0.3, text/html;q=0.7, text/html;level=1, \
                         text/html;level=2;q=0.4, */*;q=0.5";
  for (candidate, expected) in [
    (b"text/html;level=1".as_slice(), 1000),
    (b"text/html", 700),
    (b"text/plain", 300),
    (b"image/jpeg", 500),
    (b"text/html;level=2", 400),
    (b"text/html;level=3", 700),
  ] {
    let m = media_type(candidate).expect("valid candidate");
    assert_eq!(
      weight_for(&m, [FIELD]),
      Ok(Weight(expected)),
      "{:?}",
      candidate
    );
  }
}

#[test]
fn a_parameterised_wildcard_outranks_its_bare_form() {
  // §12.5.1: "The media-range can include media type parameters that are
  // applicable to that range." — of ANY shape, including a wildcard's; see
  // `weight_for`'s doc for why the key generates the section's precedence
  // list rather than transcribing it.
  let m = media_type(b"text/plain;format=flowed").expect("valid");
  assert_eq!(
    weight_for(&m, [b"text/*;q=0.1, text/*;format=flowed;q=0.9".as_slice()]),
    Ok(Weight(900))
  );
}

#[test]
fn a_literal_asterisk_type_is_not_a_wildcard() {
  let m = media_type(b"application/json").expect("valid");
  assert_eq!(
    weight_for(&m, [b"*/json;q=0.9, */*;q=0.1".as_slice()]),
    Ok(Weight(100)),
    "*/json is type/subtype with the literal type `*`, and matches nothing real"
  );
}

#[test]
fn shape_beats_parameter_count() {
  // A recorded READING, not an RFC answer: §12.5.1 orders this pair nowhere.
  let m = media_type(b"text/plain;format=flowed").expect("valid");
  assert_eq!(
    weight_for(
      &m,
      [b"text/*;format=flowed;q=0.9, text/plain;q=0.2".as_slice()]
    ),
    Ok(Weight(200))
  );
}

#[test]
fn the_three_shapes_compete_at_once_and_the_narrowest_wins() {
  // Every shape carrying the SAME parameter, so only shape separates them.
  // Not a row of either RFC's table: both tables' parameterised ranges are
  // `type/subtype`, so neither exercises a parameterised wildcard losing to a
  // parameterised exact type.
  let m = media_type(b"text/plain;format=flowed").expect("valid");
  for field in [
    b"*/*;format=flowed;q=0.2, text/*;format=flowed;q=0.5, text/plain;format=flowed;q=0.8"
      .as_slice(),
    // Reversed, because a key that depended on field order here would be
    // reading precedence off the wrong component.
    b"text/plain;format=flowed;q=0.8, text/*;format=flowed;q=0.5, */*;format=flowed;q=0.2",
  ] {
    assert_eq!(weight_for(&m, [field]), Ok(Weight(800)), "{:?}", field);
  }
  // And the bare forms of all three lose to the parameterised exact type,
  // wherever they sit.
  assert_eq!(
    weight_for(
      &m,
      [b"text/plain;format=flowed;q=0.9, */*;q=0.1, text/*;q=0.3, text/plain;q=0.6".as_slice()]
    ),
    Ok(Weight(900))
  );
}

#[test]
fn matched_count_outranks_field_order() {
  // Two ranges of the SAME shape differing only in how many of the candidate's
  // parameters they matched. Neither RFC table has this pair either.
  let m = media_type(b"text/html;a=1;b=2").expect("valid");
  for field in [
    b"text/html;a=1;q=0.4, text/html;a=1;b=2;q=0.7".as_slice(),
    b"text/html;a=1;b=2;q=0.7, text/html;a=1;q=0.4",
  ] {
    assert_eq!(weight_for(&m, [field]), Ok(Weight(700)), "{:?}", field);
  }
}

// ── RFC 822's lexical classes, asked of the walk that uses them ──────────────

// The three RFC 822 productions the MIME parameter walk is built on — `qtext`,
// `ctext` and `quoted-pair` — driven through `mime_content_type` rather than
// through a body part, because the body-part reader refuses a CR or an LF in a
// header line BEFORE this walk sees one. Two independent rules land on the same
// input there, and a test that only went through the reader would pin whichever
// fired first and say nothing about the other.
// `a_bare_line_break_octet_belongs_to_no_rfc_822_field` in `range::tests` is the
// reader's half; this is the lexis's.
//
// One level down the same thing happens again, and gets the same answer.
// `mime_content_type` refuses a value holding a CR or an LF before it walks, so
// the rows that are ABOUT a line-break octet — the LF `qtext` and `ctext` do not
// exclude, the CR and the LF behind a `quoted-pair`'s backslash, and the CR both
// productions do exclude — would be pinned there by the function's own refusal
// and not by the lexis. Those rows are driven through `MimeParams`, the walk
// itself, in the last part of this test. The function's refusal is pinned by
// `a_value_holding_a_line_break_is_refused_before_the_walk`.
#[test]
fn the_mime_lexis_is_rfc_822s_and_not_rfc_9110s() {
  // `qtext` takes exactly three characters out of `CHAR`, so every other
  // US-ASCII octet stands unescaped inside a `quoted-string` — DEL and the CTLs
  // included, which is where §5.6.4's `qdtext` and this part company.
  for interior in [&b"a\x7fb"[..], b"a\x01b", b"a\x00b", b"a\tb"] {
    let mut value = [0u8; 64];
    let value = write_value(&mut value, b"text/plain;charset=\"", interior, b"\"");
    let media = mime_content_type(value).expect("RFC 822 `qtext` admits every CHAR but three");
    assert!(
      matches!(
        media.params().next().unwrap().unwrap(),
        (b"charset", ParamValue::Quoted(got)) if got == interior
      ),
      "{interior:?}"
    );
  }

  // `quoted-pair` puts no set at all on the character behind the backslash,
  // where §5.6.4's names four. The escape is left in the interior, as the HTTP
  // walk leaves its own.
  for interior in [&b"a\\\x7fb"[..], b"a\\\x01b", b"a\\\"b"] {
    let mut value = [0u8; 64];
    let value = write_value(&mut value, b"text/plain;charset=\"", interior, b"\"");
    let media = mime_content_type(value).expect("`quoted-pair` is a backslash and any CHAR");
    assert!(
      matches!(
        media.params().next().unwrap().unwrap(),
        (b"charset", ParamValue::Quoted(got)) if got == interior
      ),
      "{interior:?}"
    );
  }

  // And the exclusions, each of which is a refusal this walk owes to one of the
  // three productions rather than to the reader above it.
  for (value, why) in [
    // `CHAR` is US-ASCII 0-127, so `obs-text` is outside all three productions —
    // the one direction in which RFC 822 is the NARROWER grammar, since
    // §5.6.4's `qdtext` admits `%x80-FF`.
    (&b"text/plain;charset=\"a\x80b\""[..], "%x80 is no `CHAR`"),
    (b"text/plain (a\x80b)", "nor inside a comment"),
    (b"text/plain;charset=\"a\\\x80b\"", "nor behind a backslash"),
    // The string and the comment that never close.
    (b"text/plain;charset=\"a", "unterminated `quoted-string`"),
    (b"text/plain;charset=\"a\\", "a dangling `quoted-pair`"),
    (b"text/plain (a", "unterminated comment"),
  ] {
    assert!(mime_content_type(value).is_none(), "{why}: {value:?}");
  }

  // The line-break octets, asked of the walk itself. Everything below is a
  // parameter section as `mime_content_type` would hand it to `MimeParams`, and
  // none of it can arrive that way through the function, which has refused the
  // value by then.
  //
  // `qtext` excludes the CR and not the LF, and `quoted-pair` is a backslash and
  // any `CHAR`, so the walk admits all three of these and hands the octet back
  // inside the parameter's span. That is the whole reason the function refuses
  // a line break before it walks, and it is why these rows pin a `Some` here
  // while `a_value_holding_a_line_break_is_refused_before_the_walk` pins the
  // refusal.
  for interior in [&b"a\nb"[..], b"a\\\rb", b"a\\\nb"] {
    let mut params = [0u8; 64];
    let params = write_value(&mut params, b";charset=\"", interior, b"\"");
    assert!(
      matches!(
        MimeParams::new(params).next(),
        Some(Ok((b"charset", ParamValue::Quoted(got)))) if got == interior
      ),
      "{interior:?}"
    );
    assert_eq!(walked(params), Some(1), "{interior:?}");
  }
  // And `ctext` is no different: the LF is a `CHAR` it does not exclude, so a
  // comment holding one is a comment, leading or trailing.
  assert_eq!(walked(b" (a\nb)"), Some(0));
  assert_eq!(walked(b";charset=us-ascii (a\nb)"), Some(1));

  // The CR is the one of the two octets both productions DO exclude by name,
  // which a comment walk that only looks for the closing paren ignores. These
  // are the three refusals the function's own rule answers first.
  for (params, why) in [
    (&b";charset=\"a\rb\""[..], "a bare CR is no `qtext`"),
    (b" (a\rb)", "a bare CR is no `ctext`"),
    (b";charset=us-ascii (a\rb)", "the same, trailing"),
  ] {
    assert_eq!(walked(params), None, "{why}: {params:?}");
  }
  // The control that keeps those from reading as a walk that refuses everything:
  // the same sections with a space where the CR stood.
  assert_eq!(walked(b";charset=\"a b\""), Some(1));
  assert_eq!(walked(b" (a b)"), Some(0));
  assert_eq!(walked(b";charset=us-ascii (a b)"), Some(1));
}

/// How many parameters `MimeParams` reads out of `params` before it ends, or
/// `None` at the first fault.
///
/// The walk alone, with no line-break rule in front of it: what
/// `mime_content_type` hands to `MimeParams` once it has accepted a value.
fn walked(params: &[u8]) -> Option<usize> {
  MimeParams::new(params).try_fold(0usize, |read, param| param.ok().map(|_| read + 1))
}

// RFC 822's `field = field-name ":" [ field-body ] CRLF` admits a CR or an LF
// inside a field body only as the CRLF of a fold, and the three productions the
// MIME walk is built on do not say so between them: `qtext` and `ctext` exclude
// the CR and not the LF, and `quoted-pair` admits both. `mime_content_type` is
// public, so the rule is the function's own and not its caller's, and what this
// pins is that it holds before the walk — which the rows in
// `the_mime_lexis_is_rfc_822s_and_not_rfc_9110s` could not, since they sat on
// the function's `Some`.
//
// The first four rows are the ones the walk ALONE admits, and they are what a
// refusal left to the caller would let through.
#[test]
fn a_value_holding_a_line_break_is_refused_before_the_walk() {
  for (value, why) in [
    (
      &b"text/plain; x=\"a\nb\""[..],
      "an LF in `qtext`, which RFC 822 does not exclude",
    ),
    (
      b"text/plain; x=\"a\\\rb\"",
      "a CR behind a backslash, which `quoted-pair` admits",
    ),
    (
      b"text/plain; x=\"a\\\nb\"",
      "an LF behind a backslash, which `quoted-pair` admits",
    ),
    (
      b"text/plain (a\nb)",
      "an LF in `ctext`, which RFC 822 does not exclude",
    ),
    // And a bare CR, which the lexis would refuse on its own in these positions
    // and which is still answered by the function's rule first.
    (b"text/plain; x=\"a\rb\"", "a bare CR in `qtext`"),
    (b"text/plain (a\rb)", "a bare CR in `ctext`"),
    (b"text/plain; x=y\r", "a trailing CR"),
    (b"\rtext/plain", "a leading CR"),
    (b"text/pl\rain", "a CR inside a token"),
    // The fold itself: a CRLF and the white space behind it, which is the one
    // way RFC 822 lets a line break into a field body, and which this function
    // cannot join into one borrowed span.
    (b"text/plain;\r\n x=y", "a folded value"),
  ] {
    assert!(mime_content_type(value).is_none(), "{why}: {value:?}");
  }

  // Everywhere a CR or an LF can be put into a value that reads without it, and
  // the answer is the same. The control is that each base value reads, so that a
  // refusal here is the octet's and not the value's. The octet goes in at every
  // offset, the two ends and the inside of a comment and a quoted-string
  // included.
  for base in [
    &b"text/plain"[..],
    b"text / plain (c)",
    b"text/plain; charset=us-ascii (Plain text)",
    b"text/plain;charset=\"a b\"; x=y",
    b"text/plain;charset=\"a\\\"b\"",
  ] {
    assert!(mime_content_type(base).is_some(), "the control: {base:?}");
    for at in 0..=base.len() {
      for octet in *b"\r\n" {
        let mut buf = [0u8; 96];
        let value = write_value(&mut buf, &base[..at], &[octet], &base[at..]);
        assert!(
          mime_content_type(value).is_none(),
          "{octet:#04x} at {at} of {base:?}"
        );
      }
    }
  }
}

// What the rule above is FOR. `encode_part_header` copies a quoted interior into
// a body part's header block verbatim and checks only that it is US-ASCII, which
// a CR and an LF both are, so a media type with a line break inside one span is a
// header injection in the writer. The claim is about every value the function
// returns, so the corpus is every octet at the positions a CR or an LF has any
// route into a span — inside a `quoted-string`, behind its backslash, inside a
// comment, inside a token, and at both ends — and the assertion is on the bytes
// that come out of the writer rather than on the value that went in.
//
// `own` is how many CRLFs the writer puts into a header block of its own, read
// off one with a plain type rather than written down, so the count follows the
// writer and not this test.
#[test]
fn nothing_mime_content_type_returns_writes_a_line_break_into_a_part_header() {
  use crate::range::{
    ContentRange,
    multipart::{PartEncoding, encode_part_header},
  };

  let range = ContentRange::bytes(0, 9, Some(10)).expect("a satisfiable byte range");
  let mut out = [0u8; 256];
  let plain = mime_content_type(b"text/plain").expect("a media type");
  let n = encode_part_header(&range, Some(&plain), PartEncoding::Absent, b"B", &mut out)
    .expect("a header block");
  let own = crlf_pairs(&out[..n]).expect("the writer's own line ends are CRLFs");
  assert!(own > 0, "the baseline has line ends of its own to count");

  let mut returned = 0usize;
  let mut written = 0usize;
  let mut check = |value: &[u8]| {
    let Some(media) = mime_content_type(value) else {
      return;
    };
    returned += 1;
    let mut out = [0u8; 256];
    let Ok(n) = encode_part_header(&range, Some(&media), PartEncoding::Absent, b"B", &mut out)
    else {
      return;
    };
    written += 1;
    assert_eq!(
      crlf_pairs(&out[..n]),
      Some(own),
      "{value:?} wrote {:?}",
      &out[..n]
    );
  };

  // Each pair is what stands either side of the octet under test.
  for (head, tail) in [
    (&b"text/plain;x=\"a"[..], &b"b\""[..]),
    (b"text/plain;x=\"a\\", b"b\""),
    (b"text/plain (a", b"b)"),
    (b"text/plain; x=a", b"b"),
    (b"text/plain;x=\"", b"\""),
    (b"te", b"xt/plain"),
    (b"text/plain", b""),
    (b"", b"text/plain"),
  ] {
    for octet in 0..=u8::MAX {
      let mut buf = [0u8; 96];
      check(write_value(&mut buf, head, &[octet], tail));
    }
    // And the two orders of a CR and an LF together, which is a fold.
    for pair in [b"\r\n", b"\n\r"] {
      let mut buf = [0u8; 96];
      check(write_value(&mut buf, head, pair, tail));
    }
  }

  // A corpus that returned nothing would pass for the wrong reason. The
  // `quoted-string`, `quoted-pair` and comment shapes alone admit over a hundred
  // octets each.
  assert!(returned > 400, "{returned} values read");
  assert!(written > 400, "{written} values written");
}

/// How many CRLF pairs `bytes` holds, or `None` when a CR or an LF stands
/// anywhere that is not one.
fn crlf_pairs(bytes: &[u8]) -> Option<usize> {
  let mut pairs = 0usize;
  let mut rest = bytes.iter().copied();
  while let Some(byte) = rest.next() {
    match byte {
      b'\r' if rest.next() == Some(b'\n') => pairs += 1,
      b'\r' | b'\n' => return None,
      _ => {}
    }
  }
  Some(pairs)
}

// The same octets in an HTTP field section, where §5.6.4 is the grammar in force
// and this crate's answer must not have moved. The separation is the whole point
// of two parsers: `media_type` is byte for byte what it was.
#[test]
fn the_http_quoted_string_alphabet_did_not_move() {
  for value in [
    &b"text/plain;charset=\"a\x7fb\""[..],
    b"text/plain;charset=\"a\x01b\"",
    b"text/plain;charset=\"a\\\x01b\"",
  ] {
    assert_eq!(
      media_type(value).unwrap_err(),
      MediaError::Parameters(crate::grammar::ListError::InvalidQuotedByte),
      "{value:?}"
    );
  }
  // And `obs-text`, which §5.6.4 admits and RFC 822's `CHAR` does not: the one
  // value the HTTP parser takes and the MIME parser refuses.
  let obs = media_type(b"text/plain;charset=\"a\x80b\"").expect("obs-text is `qdtext`");
  assert!(matches!(
    obs.params().next().unwrap().unwrap(),
    (b"charset", ParamValue::Quoted(b"a\x80b"))
  ));
  assert!(mime_content_type(b"text/plain;charset=\"a\x80b\"").is_none());
}

// RFC 2045 §5.1 offers `x-token` at THREE productions — `type` and `subtype`
// through `extension-token`, and §6.1's `mechanism` — so a copy of the rule at
// one of them leaves the other two admitting `x-/plain` and `text/x-`, each of
// which is a `token` in the position it sits in and is no `x-token`: §5.1
// spells that one as "The two characters "X-" or "x-" followed, with no
// intervening white space, by any token", whose tail is `token` and therefore
// `1*<…>`.
//
// Neither registry alternative can take them either, so they match nothing at
// all. RFC 2046 §6: "A media type value beginning with the characters "X-" is a
// private value, to be used by consenting systems by mutual agreement." and
// "publicly specified values shall never begin with "X-"".
#[test]
fn a_bare_x_names_no_type_and_no_subtype() {
  for value in [
    // The two verified inputs, in both spellings §5.1 gives the prefix.
    &b"x-/plain"[..],
    b"X-/plain",
    b"text/x-",
    b"text/X-",
    // Both halves at once, and the RFC 822 comments and white space §5.1 admits
    // around each — stripping a comment must not leave an empty `x-token`
    // looking like a longer one.
    b"x-/x-",
    b"x- / plain",
    b"text / x-",
    b"(c) x- /plain",
    b"text/x-(c)",
  ] {
    assert!(mime_content_type(value).is_none(), "{value:?}");
  }

  // The differential partner of each: one byte more and the value IS an
  // `x-token` in that position, which §5.1 admits as an `extension-token`.
  for (value, ty, subtype) in [
    (&b"x-a/plain"[..], "x-a", "plain"),
    (b"text/x-a", "text", "x-a"),
    (b"X-a/X-b", "X-a", "X-b"),
    // And the tail is a whole `token` rather than its first byte: `{` and `}`
    // are `token` characters here, which the module table's fifth row pins.
    (b"application/x-{foo}", "application", "x-{foo}"),
  ] {
    let media = mime_content_type(value).expect("an x-token is an extension-token");
    assert_eq!(media.ty(), ty, "{value:?}");
    assert_eq!(media.subtype(), subtype, "{value:?}");
  }

  // The prefix is BOTH characters. `x` and `xy` are outside the namespace, so
  // each position takes the other alternative — an `ietf-token` or an
  // `iana-token`, as far as bytes can tell — and the differential is between two
  // answers rather than between a refusal and itself.
  for value in [&b"x/plain"[..], b"xy/plain", b"text/x", b"text/xy"] {
    assert!(mime_content_type(value).is_some(), "{value:?}");
  }

  // And RFC 9110 §8.3.1 has not moved, because it has no `extension-token` at
  // all: it spells `type = token` and `subtype = token`, and `x-` is a `token`.
  // The two grammars disagree here on purpose, which is why the refusal for a
  // BODY PART belongs to `encode_part_header` rather than to this parser.
  for value in [&b"x-/plain"[..], b"text/x-"] {
    assert!(media_type(value).is_ok(), "{value:?}");
  }
}

/// Lays `head`, `middle` and `tail` end to end in `out`, for the fixtures whose
/// middle is a byte string a Rust literal cannot hold beside its neighbours.
fn write_value<'b>(out: &'b mut [u8], head: &[u8], middle: &[u8], tail: &[u8]) -> &'b [u8] {
  let mut at = 0;
  for piece in [head, middle, tail] {
    out[at..at + piece.len()].copy_from_slice(piece);
    at += piece.len();
  }
  &out[..at]
}

// ── The equality that was never right ────────────────────────────────────────

// A `PartialEq` derived over the bytes as written answers `false` for all three
// probes below, each of which names one media type. There is no derive rather
// than a repaired one: media-type equivalence needs answers
// this crate does not have — parameter order, duplicate parameters, which
// parameter values are case-sensitive — and RFC 9110 §5.6.6 settles only the
// first of those three, saying that "Parameter names are case-insensitive.
// Parameter values might or might not be case-sensitive, depending on the
// semantics of the parameter name."
//
// So what a caller asks is a question it can state, and this is that question:
// the two tokens compared as §8.3.1 says to compare them ("The type and subtype
// tokens are case-insensitive."), and the parameters walked under the caller's
// own rule. `ContentRange` is the precedent — no derive, for the same reason,
// over §14.1's case-insensitive `range-unit`.
#[test]
fn one_media_type_written_two_ways_is_compared_by_its_pieces() {
  // Probe one: case. §8.3.1's own sentence, and the derive said `false`.
  let lower = media_type(b"text/plain").expect("valid");
  let upper = media_type(b"TEXT/PLAIN").expect("valid");
  assert!(
    lower.ty().eq_ignore_ascii_case(upper.ty())
      && lower.subtype().eq_ignore_ascii_case(upper.subtype()),
    "one media type, two spellings of its tokens"
  );
  // And the crate's own comparison over the same bytes, since that is what a
  // `no_std` caller holding `&[u8]` reaches for.
  assert!(crate::grammar::eq_ignore_ascii(
    upper.ty().as_bytes(),
    lower.ty()
  ));

  // Probe two: the `OWS` §5.6.6 puts around a parameter's `;`. One media type
  // with one parameter, twice; the derive said `false` because the members'
  // bytes differ.
  let tight = media_type(b"text/plain;charset=utf-8").expect("valid");
  let spaced = media_type(b"text/plain; charset=utf-8").expect("valid");
  for (a, b) in tight.params().zip(spaced.params()) {
    // `ParamValue` derives no equality either, and for a reason of its own that
    // its doc gives: §5.6.6 makes a `token` and a `quoted-string` spelling of
    // one value equivalent and leaves the CASE question to the parameter's own
    // name. So the parameter is compared as that section makes it comparable —
    // "Parameter names are case-insensitive." for the name, and the value with
    // the quoted-string's spelling taken back out of it.
    let (a_name, a_value) = a.expect("well formed");
    let (b_name, b_value) = b.expect("well formed");
    assert!(a_name.eq_ignore_ascii_case(b_name));
    assert!(a_value.unescaped().eq(b_value.unescaped()));
  }
  assert_eq!(tight.params().count(), 1);
  assert_eq!(tight.params().count(), spaced.params().count());

  // Probe three, the one the MIME parser added: the same value read in the two
  // grammars. `range::multipart`'s reader is where a MIME-parsed `MediaType`
  // comes from, and `a_mime_read_content_type_re_frames_through_the_writer` is
  // where the pair is measured end to end; here it is enough that the pieces are
  // what the comparison is made of, whichever parser produced them.
  assert_eq!((tight.ty(), tight.subtype()), (lower.ty(), lower.subtype()));
}

// A derived `Eq`/`PartialEq` on `MediaRange` compares the same bytes it would
// on `MediaType`, so removing one derive and keeping the other answers a type
// rather than the claim underneath. Same two probes as
// `one_media_type_written_two_ways_is_compared_by_its_pieces`, same result,
// over `accept`'s output instead of `media_type`'s.
#[test]
fn one_media_range_written_two_ways_is_compared_by_its_pieces() {
  // Probe one: case. §8.3.1's tokens, reused by `media-range` (§12.5.1).
  let lower = accept([b"text/html".as_slice()])
    .next()
    .expect("one")
    .expect("valid");
  let upper = accept([b"TEXT/HTML".as_slice()])
    .next()
    .expect("one")
    .expect("valid");
  assert!(
    lower
      .ty()
      .expect("not a wildcard")
      .eq_ignore_ascii_case(upper.ty().expect("not a wildcard"))
      && lower
        .subtype()
        .expect("not a wildcard")
        .eq_ignore_ascii_case(upper.subtype().expect("not a wildcard")),
    "one media range, two spellings of its tokens"
  );

  // Probe two: the `OWS` §5.6.6 puts around a parameter's `;`. One range with
  // one parameter, twice; the derive said `false` because the members' bytes
  // differ.
  let tight = accept([b"text/html;level=3".as_slice()])
    .next()
    .expect("one")
    .expect("valid");
  let spaced = accept([b"text/html; level=3".as_slice()])
    .next()
    .expect("one")
    .expect("valid");
  for (a, b) in tight.params().zip(spaced.params()) {
    // Compared the way the media-type test above compares them, and for the
    // same reason.
    let (a_name, a_value) = a.expect("well formed");
    let (b_name, b_value) = b.expect("well formed");
    assert!(a_name.eq_ignore_ascii_case(b_name));
    assert!(a_value.unescaped().eq(b_value.unescaped()));
  }
  assert_eq!(tight.params().count(), 1);
  assert_eq!(tight.params().count(), spaced.params().count());
}

#[test]
fn a_residual_tie_takes_the_first_in_field_order() {
  // Also a recorded reading. The contract is that the choice is STABLE.
  let m = media_type(b"text/plain").expect("valid");
  assert_eq!(
    weight_for(&m, [b"text/plain;q=0.3, text/plain;q=0.9".as_slice()]),
    Ok(Weight(300))
  );
}

#[test]
fn an_equal_specificity_tie_is_settled_by_the_strict_comparison_alone() {
  // The strict `<` and its no-positional-counter contract are `weight_for_with`'s
  // (see its body). Pinned on both sides of a §5.2 line join here, since the
  // walk is one list either way and a tie has to be decided the same way in
  // both places.
  let plain = media_type(b"text/plain").expect("valid");
  // Equal shape, equal parameter count (zero), within one line.
  assert_eq!(
    weight_for(&plain, [b"text/plain;q=0.3, text/plain;q=0.9".as_slice()]),
    Ok(Weight(300))
  );
  // The same tie across a line boundary.
  assert_eq!(
    weight_for(
      &plain,
      [b"text/plain;q=0.3".as_slice(), b"text/plain;q=0.9"]
    ),
    Ok(Weight(300))
  );
  // Equal shape and a nonzero equal parameter count, both ways round.
  let one = media_type(b"text/plain;a=1").expect("valid");
  assert_eq!(
    weight_for(
      &one,
      [b"text/plain;a=1;q=0.3, text/plain;a=1;q=0.9".as_slice()]
    ),
    Ok(Weight(300))
  );
  assert_eq!(
    weight_for(
      &one,
      [b"text/plain;a=1;q=0.3".as_slice(), b"text/plain;a=1;q=0.9"]
    ),
    Ok(Weight(300))
  );
  // Wildcards tie with each other too, and the first still wins.
  assert_eq!(
    weight_for(&plain, [b"*/*;q=0.2".as_slice(), b"*/*;q=0.8"]),
    Ok(Weight(200))
  );
  // A tie is not a rank: a genuinely higher-precedence range on a LATER line
  // still displaces an earlier one, so this is a tie rule and not last-loses.
  assert_eq!(
    weight_for(&plain, [b"*/*;q=0.2".as_slice(), b"text/plain;q=0.8"]),
    Ok(Weight(800))
  );
}

#[test]
fn duplicate_range_parameters_match_per_instance() {
  let one = media_type(b"text/html;a=1").expect("valid");
  let two = media_type(b"text/html;a=1;a=1").expect("valid");
  let field = [b"text/html;a=1;a=1;q=0.8, text/html;a=1;q=0.3".as_slice()];
  // The doubled range needs TWO instances and the first candidate has one.
  assert_eq!(weight_for(&one, field), Ok(Weight(300)));
  // The second candidate has both, so the doubled range earns its count.
  assert_eq!(weight_for(&two, field), Ok(Weight(800)));
}

#[test]
fn duplicate_instances_pair_up_in_any_order_and_never_inflate_precedence() {
  // Per instance means PAIRING, not positional equality: `a=2;a=1` against a
  // candidate's `a=1;a=2` spends both instances and counts two.
  let both = media_type(b"text/html;a=1;a=2").expect("valid");
  assert_eq!(
    weight_for(
      &both,
      [b"text/html;a=2;a=1;q=0.8, text/html;a=1;q=0.3".as_slice()]
    ),
    Ok(Weight(800))
  );
  // A doubled range whose second instance has no unspent counterpart matches
  // nothing, even though the NAME appears twice on both sides.
  let twice_the_same = media_type(b"text/html;a=1;a=1").expect("valid");
  assert_eq!(
    weight_for(
      &twice_the_same,
      [b"text/html;a=1;a=2;q=0.8, text/html;a=1;q=0.3".as_slice()]
    ),
    Ok(Weight(300))
  );
  // The reading's whole point: repetition may not buy precedence. Under set
  // membership the tripled range would win with 0.9, and a range that says
  // strictly less about the candidate would outrank the one that describes it
  // exactly.
  let described = media_type(b"text/html;a=1;b=2").expect("valid");
  assert_eq!(
    weight_for(
      &described,
      [b"text/html;a=1;a=1;a=1;q=0.9, text/html;a=1;b=2;q=0.2".as_slice()]
    ),
    Ok(Weight(200))
  );
}

#[test]
fn a_range_parameter_the_candidate_lacks_does_not_match() {
  let m = media_type(b"text/plain").expect("valid");
  assert_eq!(
    weight_for(
      &m,
      [b"text/plain;format=flowed;q=0.9, */*;q=0.1".as_slice()]
    ),
    Ok(Weight(100))
  );
}

#[test]
fn a_candidate_parameter_the_range_lacks_still_matches() {
  let m = media_type(b"text/html;level=3").expect("valid");
  assert_eq!(
    weight_for(&m, [b"text/*;q=0.3".as_slice()]),
    Ok(Weight(300))
  );
}

#[test]
fn parameter_values_compare_after_unescaping_and_byte_exact() {
  let m = media_type(b"text/html;charset=utf-8").expect("valid");
  // Quoted and unquoted are the same value (§5.6.6).
  assert_eq!(
    weight_for(
      &m,
      [b"text/html;charset=\"utf-8\";q=0.6, */*;q=0.1".as_slice()]
    ),
    Ok(Weight(600))
  );
  // Escapes are removed before comparing (§5.6.4's recipient MUST).
  assert_eq!(
    weight_for(
      &m,
      [b"text/html;charset=\"utf\\-8\";q=0.6, */*;q=0.1".as_slice()]
    ),
    Ok(Weight(600))
  );
  // Byte-exact is the DEFAULT, not the whole rule: §8.3.1 leaves which
  // parameters fold to each registration, so a parameter RFC 9110 says nothing
  // about compares as written and a case-different range falls through to the
  // coarser match. `charset`, which RFC 9110 DOES settle, is the one exception
  // and has its own tests below.
  let boundary = media_type(b"multipart/form-data;boundary=abc").expect("valid");
  assert_eq!(
    weight_for(
      &boundary,
      [b"multipart/form-data;boundary=ABC;q=0.6, */*;q=0.1".as_slice()]
    ),
    Ok(Weight(100))
  );
}

#[test]
fn a_charset_value_folds_case_so_a_q_zero_range_is_not_escaped() {
  // §8.3.2: "In the fields defined by this document, charset names appear
  // either in parameters (Content-Type), or, for Accept-Encoding, in the form
  // of a plain token. In both cases, charset names are matched
  // case-insensitively."
  //
  // The sharp case, and why this is not cosmetic: a field that refuses this
  // representation OUTRIGHT must not be answered with the full weight of the
  // range behind it. Comparing `charset` byte-exact makes the `q=0` range miss
  // and the bare `text/plain` range win, which tells a server to serve, at
  // weight 1, what the client just refused.
  let m = media_type(b"text/plain;charset=utf-8").expect("valid");
  assert_eq!(
    weight_for(
      &m,
      [b"text/plain;charset=UTF-8;q=0, text/plain;q=1".as_slice()]
    ),
    Ok(Weight::ZERO)
  );
  // The same fold the other way round — the candidate is the upper-case one —
  // and through a quoted-string, since §5.6.6 makes the two forms one value.
  let upper = media_type(b"text/plain;charset=UTF-8").expect("valid");
  assert_eq!(
    weight_for(
      &upper,
      [b"text/plain;charset=\"utf-8\";q=0, text/plain;q=1".as_slice()]
    ),
    Ok(Weight::ZERO)
  );
  // And it is a MATCH, not merely a refusal: the folded range wins its own
  // weight where the coarser one would otherwise have given `0.1`.
  assert_eq!(
    weight_for(
      &m,
      [b"text/plain;charset=UTF-8;q=0.6, */*;q=0.1".as_slice()]
    ),
    Ok(Weight(600))
  );
  // §5.6.6 makes the parameter NAME case-insensitive, so the exception is
  // selected by which parameter this is rather than by how it is spelled.
  let named = media_type(b"text/plain;Charset=utf-8").expect("valid");
  assert_eq!(
    weight_for(
      &named,
      [b"text/plain;CHARSET=UTF-8;q=0, text/plain;q=1".as_slice()]
    ),
    Ok(Weight::ZERO)
  );
}

#[test]
fn a_charset_differing_in_value_still_does_not_match() {
  // The mirror of the test above, and what keeps it from being "charset always
  // matches": folding CASE is not folding the value. Two different charset
  // names are two different values, so the `q=0` range does not apply and the
  // wildcard behind it does.
  let m = media_type(b"text/plain;charset=utf-8").expect("valid");
  assert_eq!(
    weight_for(
      &m,
      [b"text/plain;charset=ISO-8859-1;q=0, */*;q=0.1".as_slice()]
    ),
    Ok(Weight(100))
  );
  // Nor is it a prefix match, in either direction.
  assert_eq!(
    weight_for(&m, [b"text/plain;charset=UTF-88;q=0, */*;q=0.1".as_slice()]),
    Ok(Weight(100))
  );
  assert_eq!(
    weight_for(&m, [b"text/plain;charset=UTF;q=0, */*;q=0.1".as_slice()]),
    Ok(Weight(100))
  );
}

#[test]
fn a_non_charset_parameter_value_still_compares_byte_exact() {
  // The exception stays an exception. RFC 9110 gives `boundary` no case rule
  // at all, so a range whose `boundary` differs only in case does not match
  // and a `q=0` on it does not reach this candidate.
  let m = media_type(b"multipart/form-data;boundary=AbC").expect("valid");
  assert_eq!(
    weight_for(
      &m,
      [b"multipart/form-data;boundary=abc;q=0, */*;q=0.1".as_slice()]
    ),
    Ok(Weight(100))
  );
  // The same for a parameter that merely LOOKS like the exception: the rule is
  // on the name `charset`, not on anything that contains it.
  let near = media_type(b"text/html;charsets=UTF-8").expect("valid");
  assert_eq!(
    weight_for(
      &near,
      [b"text/html;charsets=utf-8;q=0, */*;q=0.1".as_slice()]
    ),
    Ok(Weight(100))
  );
  let level = media_type(b"text/html;level=A").expect("valid");
  assert_eq!(
    weight_for(&level, [b"text/html;level=a;q=0, */*;q=0.1".as_slice()]),
    Ok(Weight(100))
  );
  // …and byte-exact still ADMITS the identical value, so those three are
  // matching failures rather than a parameter that can never match at all.
  assert_eq!(
    weight_for(&m, [b"multipart/form-data;boundary=AbC;q=0".as_slice()]),
    Ok(Weight::ZERO)
  );
  // The same answer through the policy entry point with an empty policy, which
  // is what `weight_for` passes: the two must not drift apart.
  assert_eq!(
    weight_for_with(
      &m,
      [b"multipart/form-data;boundary=abc;q=0, */*;q=0.1".as_slice()],
      NO_FOLDING
    ),
    Ok(Weight(100))
  );
}

/// A policy that adds nothing — the one `weight_for` passes.
const NO_FOLDING: fn(&[u8], &[u8], &[u8]) -> bool = |_, _, _| false;

/// RFC 9782 §6.3 registers `eat_profile` for `application/eat+cwt` with a
/// case-insensitive value. RFC 9110 settles nothing about it, so it is exactly
/// the class `weight_for_with` exists for.
const EAT_PROFILE: fn(&[u8], &[u8], &[u8]) -> bool = |ty, subtype, name| {
  ty.eq_ignore_ascii_case(b"application")
    && subtype.eq_ignore_ascii_case(b"eat+cwt")
    && name.eq_ignore_ascii_case(b"eat_profile")
};

#[test]
fn a_registered_parameter_needs_the_callers_own_rule() {
  // The reproduction, asserted on BOTH sides so it pins the hook rather than a
  // value: the default is byte-exact and misses the refusal, and the caller's
  // own rule sees it. A test asserting only the second would also pass if the
  // default had started folding everything.
  let m =
    media_type(b"application/eat+cwt;eat_profile=\"tag:evidence.example,2022\"").expect("valid");
  let field = b"application/eat+cwt;eat_profile=\"TAG:EVIDENCE.EXAMPLE,2022\";q=0, */*;q=1";

  // Byte-exact: the `q=0` range does not match, and the wildcard behind it
  // answers. This is the documented default, and the reason the doc warns that
  // a refusal can be missed.
  assert_eq!(weight_for(&m, [field.as_slice()]), Ok(Weight::ONE));
  assert_eq!(
    weight_for_with(&m, [field.as_slice()], NO_FOLDING),
    Ok(Weight::ONE)
  );

  // With the registration's rule supplied, the refusal is seen.
  assert_eq!(
    weight_for_with(&m, [field.as_slice()], EAT_PROFILE),
    Ok(Weight::ZERO)
  );

  // And folding is still not blanket matching: a different profile is a
  // different value under the same policy, so the `q=0` misses on merit.
  assert_eq!(
    weight_for_with(
      &m,
      [b"application/eat+cwt;eat_profile=\"tag:other.example,2022\";q=0, */*;q=1".as_slice()],
      EAT_PROFILE
    ),
    Ok(Weight::ONE)
  );
}

#[test]
fn the_folding_policy_is_keyed_on_the_media_type_and_not_the_name_alone() {
  // A parameter is registered PER media type, so the policy is asked about all
  // three. `EAT_PROFILE` answers only for `application/eat+cwt`; the same
  // parameter name on another type keeps comparing byte-exact.
  let other =
    media_type(b"application/eat+jwt;eat_profile=\"tag:evidence.example,2022\"").expect("valid");
  assert_eq!(
    weight_for_with(
      &other,
      [b"application/eat+jwt;eat_profile=\"TAG:EVIDENCE.EXAMPLE,2022\";q=0, */*;q=1".as_slice()],
      EAT_PROFILE
    ),
    Ok(Weight::ONE),
    "the policy names eat+cwt, not eat+jwt"
  );

  // The type handed to the policy is the CANDIDATE's, not the range's: this
  // range is `*/*` and carries no type of its own, and the parameter must still
  // fold, because the candidate is what the registration is about.
  let cwt =
    media_type(b"application/eat+cwt;eat_profile=\"tag:evidence.example,2022\"").expect("valid");
  // The trailing `*/*;q=1` MATCHES either way, so this assertion discriminates:
  // without the fold the parameterised range misses and the bare wildcard
  // answers `ONE`; with it the parameterised range outranks the bare one on
  // matched-parameter count and the `q=0` answers.
  assert_eq!(
    weight_for_with(
      &cwt,
      [b"*/*;eat_profile=\"TAG:EVIDENCE.EXAMPLE,2022\";q=0, */*;q=1".as_slice()],
      EAT_PROFILE
    ),
    Ok(Weight::ZERO)
  );
}

#[test]
fn charset_folds_even_when_the_policy_adds_nothing() {
  // §8.3.2 is RFC 9110's own rule, not a default a caller may switch off, so
  // it applies UNDER any policy. A design that made `charset` merely the
  // default argument would answer `ONE` here the moment a caller supplied a
  // policy of its own — which is a silent regression on the most common
  // parameter there is.
  let m = media_type(b"text/plain;charset=utf-8").expect("valid");
  let field = b"text/plain;charset=UTF-8;q=0, text/plain;q=1";
  assert_eq!(weight_for(&m, [field.as_slice()]), Ok(Weight::ZERO));
  assert_eq!(
    weight_for_with(&m, [field.as_slice()], NO_FOLDING),
    Ok(Weight::ZERO)
  );
  // Including under a policy that is busy with something else entirely.
  assert_eq!(
    weight_for_with(&m, [field.as_slice()], EAT_PROFILE),
    Ok(Weight::ZERO)
  );
}

#[test]
fn parameter_names_compare_case_insensitively() {
  let m = media_type(b"text/html;Charset=utf-8").expect("valid");
  assert_eq!(
    weight_for(&m, [b"text/html;charset=utf-8;q=0.6, */*;q=0.1".as_slice()]),
    Ok(Weight(600))
  );
}

#[test]
fn an_unmatched_candidate_weighs_zero() {
  // §12.4.3: "If no wildcard is present, values that are not explicitly
  // mentioned in the field are considered unacceptable."
  //
  // Row 3 of the three-way rule on `weight_for`: the field was SENT and did
  // not mention this candidate. Row 1 — no field at all — is a different input
  // with a different answer; see the absence test below before changing any of
  // these to `ONE`.
  let m = media_type(b"image/png").expect("valid");
  assert_eq!(weight_for(&m, [b"text/html".as_slice()]), Ok(Weight::ZERO));
  assert_eq!(weight_for(&m, [b"".as_slice()]), Ok(Weight::ZERO));
  // An explicit q=0 is the same answer, and the RFC draws no distinction.
  assert_eq!(weight_for(&m, [b"*/*;q=0".as_slice()]), Ok(Weight::ZERO));
}

/// No field lines at all — the natural spelling of a request that carried no
/// `Accept` header.
const NO_ACCEPT: [&[u8]; 0] = [];

#[test]
fn an_absent_accept_field_is_no_preference_not_a_refusal() {
  // §12.4.1, titled Absence: "For each of the content negotiation fields, a
  // request that does not contain the field implies that the sender has no
  // preference on that dimension of negotiation."
  //
  // Row 1 of `weight_for`'s three-way rule. No preference is not a refusal, so
  // the candidate keeps §12.4.2's default weight and no matching happens at
  // all — including for a candidate no real field would have named.
  let m = media_type(b"text/html").expect("valid");
  assert_eq!(weight_for(&m, NO_ACCEPT), Ok(Weight::ONE));
  let odd = media_type(b"application/vnd.example+json;v=3").expect("valid");
  assert_eq!(weight_for(&odd, NO_ACCEPT), Ok(Weight::ONE));

  // The CONTRAST is what this test exists for, so it is asserted here rather
  // than left to the tests either side: an answer of `ONE` for row 1 is only
  // right if rows 2 and 3 are still `ZERO`. A rule that returned `ONE`
  // whenever nothing matched would satisfy the two assertions above and be
  // wrong about every present field.
  assert_eq!(
    weight_for(&m, [b"".as_slice()]),
    Ok(Weight::ZERO),
    "row 2: a field that WAS sent, with an empty list"
  );
  assert_eq!(
    weight_for(&m, [b"image/png".as_slice()]),
    Ok(Weight::ZERO),
    "row 3: a field that WAS sent, naming something else"
  );
}

#[test]
fn a_present_but_empty_accept_field_is_not_an_absent_one() {
  // Row 2, on its own (see `weight_for`'s doc for why an empty list is still a
  // field the sender was entitled to write). It was SENT, it named no range,
  // and §12.4.3 makes an unmentioned value unacceptable — which is the same
  // answer as row 3 and NOT the answer to row 1.
  let m = media_type(b"text/html").expect("valid");
  for field in [
    b"".as_slice(),
    // Whitespace is OWS, not a range (§5.6.3).
    b" ",
    // §5.6.1.2: "A recipient MUST parse and ignore a reasonable number of
    // empty list elements".
    b",",
    b" , ,",
  ] {
    assert_eq!(weight_for(&m, [field]), Ok(Weight::ZERO), "{field:?}");
  }
  // Several lines that are all empty are still a field that was sent: §5.2
  // joins them into one value, and that value names no range either.
  assert_eq!(
    weight_for(&m, [b"".as_slice(), b""]),
    Ok(Weight::ZERO),
    "two empty lines are a present field, not an absent one"
  );
  // And one empty line is not a shorter way of writing no lines: the two
  // inputs differ, and so do the answers.
  assert_ne!(weight_for(&m, [b"".as_slice()]), weight_for(&m, NO_ACCEPT));
}

#[test]
fn the_absence_rule_leaves_a_present_field_alone() {
  // Reading presence off the input costs the walk its first line, which is
  // handed straight back to it. These pin that nothing was dropped or
  // reordered on the way.
  let m = media_type(b"text/html").expect("valid");
  // A matching range on the ONLY line still wins its own weight.
  assert_eq!(
    weight_for(&m, [b"text/html;q=0.4, */*;q=0.1".as_slice()]),
    Ok(Weight(400))
  );
  // A range on the FIRST line is still reachable when later lines follow it.
  assert_eq!(
    weight_for(&m, [b"text/html;q=0.4".as_slice(), b"image/png;q=0.9"]),
    Ok(Weight(400))
  );
  // An empty FIRST line is a present field whose later lines still walk: §5.2
  // joins them with a comma, and §5.6.1.2 ignores the empty element it makes.
  assert_eq!(
    weight_for(&m, [b"".as_slice(), b"text/html;q=0.4"]),
    Ok(Weight(400))
  );
  // A fault on the first line is still a fault, rather than an absence.
  assert_eq!(
    weight_for(&m, [b"text/html;q=bogus".as_slice()]),
    Err(MediaError::BadWeight)
  );
}

#[test]
fn a_malformed_accept_yields_err_not_a_weight() {
  let m = media_type(b"text/html").expect("valid");
  assert_eq!(
    weight_for(&m, [b"text/html;q=blah".as_slice()]),
    Err(MediaError::BadWeight)
  );
}

#[test]
fn a_candidate_past_the_tracking_bound_is_refused_not_mis_ranked() {
  // The two fixtures are sized off the published constant.
  assert_eq!(MAX_TRACKED_PARAMS, 16);
  const SIXTEEN: &[u8] = b"text/plain;p1=1;p2=2;p3=3;p4=4;p5=5;p6=6;p7=7;p8=8;\
                           p9=9;p10=10;p11=11;p12=12;p13=13;p14=14;p15=15;p16=16";
  const SEVENTEEN: &[u8] = b"text/plain;p1=1;p2=2;p3=3;p4=4;p5=5;p6=6;p7=7;p8=8;\
                             p9=9;p10=10;p11=11;p12=12;p13=13;p14=14;p15=15;p16=16;\
                             p17=17";
  let sixteen = media_type(SIXTEEN).expect("valid candidate");
  let seventeen = media_type(SEVENTEEN).expect("valid candidate");
  assert_eq!(sixteen.params().count(), MAX_TRACKED_PARAMS);
  assert_eq!(seventeen.params().count(), MAX_TRACKED_PARAMS + 1);
  // Every slot reachable: the range's parameter matches none of the sixteen,
  // so the walk sees all of them and still answers.
  let field = [b"text/plain;zz=1;q=0.9, */*;q=0.1".as_slice()];
  assert_eq!(weight_for(&sixteen, field), Ok(Weight(100)));
  // One instance more than the walk can record: a refusal, never a weight that
  // silently ignored the parameters it could not see.
  assert_eq!(
    weight_for(&seventeen, field),
    Err(MediaError::TooManyParameters)
  );
  // A PARAMETERLESS range spends no slot, so the bound never reaches it and the
  // same 17-parameter candidate still matches at every shape.
  for line in [
    b"*/*;q=0.4".as_slice(),
    b"text/*;q=0.4",
    b"text/plain;q=0.4",
  ] {
    assert_eq!(
      weight_for(&seventeen, [line]),
      Ok(Weight(400)),
      "{:?}",
      line
    );
  }
  // Nor is the refusal categorical: a range parameter answered before the
  // bound never needs a slot past it.
  assert_eq!(
    weight_for(&seventeen, [b"text/plain;p1=1;q=0.7".as_slice()]),
    Ok(Weight(700))
  );
  // A range parameter whose only match sits at the candidate's 17th instance
  // (index 16): the walk exhausts the tracking bound before it ever reaches
  // that instance, so this takes the same `TooManyParameters` arm the
  // no-match case above does, not a distinct code path. It pins that the
  // sharp edge sits at 16, and that overflowing it is reported as a refusal
  // rather than as a silent non-match.
  assert_eq!(
    weight_for(&seventeen, [b"text/plain;p17=17;q=0.7".as_slice()]),
    Err(MediaError::TooManyParameters)
  );
}

#[test]
fn type_and_subtype_compare_case_insensitively() {
  // RFC 9110 §8.3.1: "The type and subtype tokens are case-insensitive." An RFC
  // rule rather than one of the readings §5.3's key records, and the only test
  // in this file that fails if either half of the comparison becomes `!=`.
  let upper = media_type(b"TEXT/Plain").expect("valid");
  // `text/*` exercises the type half alone — a `type/*` range never reads a
  // subtype — and `text/plain` exercises both and outranks it, so the answer
  // moves whichever half stops folding case: 0.3 if only the subtype does,
  // 0 if the type does.
  assert_eq!(
    weight_for(&upper, [b"text/*;q=0.3, text/plain;q=0.7".as_slice()]),
    Ok(Weight(700))
  );
  // The fold is symmetric, so it also holds with the cases swapped between the
  // field and the candidate.
  let lower = media_type(b"text/plain").expect("valid");
  assert_eq!(
    weight_for(&lower, [b"TEXT/*;q=0.3, TEXT/PLAIN;q=0.7".as_slice()]),
    Ok(Weight(700))
  );
  // Folding case is not folding tokens together: `html` is still not `plain`,
  // in any case.
  assert_eq!(
    weight_for(&upper, [b"TEXT/HTML;q=0.9, */*;q=0.1".as_slice()]),
    Ok(Weight(100))
  );
}

#[test]
fn a_field_split_across_lines_is_one_list_with_one_running_order() {
  // RFC 9110 §5.2 makes a repeated field one comma-joined value, and `accept`
  // walks the lines as that one list. Two consequences live only here.
  let m = media_type(b"text/plain").expect("valid");
  // First: a later line's range is reachable at all, and wins on merit.
  assert_eq!(
    weight_for(&m, [b"text/*;q=0.3".as_slice(), b"text/plain;q=0.8"]),
    Ok(Weight(800))
  );
  // Second: the same strict-`<` tie rule (see `weight_for_with`'s body) reaches
  // ACROSS the join, not only within a line — the two `text/plain` ranges tie
  // on shape and on matched parameter count, and the incumbent from the FIRST
  // line still stands against the SECOND line's tying range.
  assert_eq!(
    weight_for(
      &m,
      [
        b"text/html;q=0.1, text/plain;q=0.3".as_slice(),
        b"text/plain;q=0.9"
      ]
    ),
    Ok(Weight(300))
  );
}

#[test]
fn a_value_spanning_the_join_surfaces_through_weight_for() {
  // The design's one partiality: a quoted value opened on one line and closed
  // on the next is well formed and not one contiguous slice, so it is an error
  // rather than a weight — and the error has to travel out of `weight_for`,
  // not be skipped as an unmatched range.
  let m = media_type(b"text/plain").expect("valid");
  assert_eq!(
    weight_for(
      &m,
      [
        b"text/plain;boundary=\"a".as_slice(),
        b"b\";q=0.5, */*;q=0.1"
      ]
    ),
    Err(MediaError::ValueSpansFieldLines)
  );
}

// A media type's parameters, such as a multipart `boundary`, are walked in the
// grammar the value was read in, and the walk holds their text. `Debug` of it
// names the grammar and prints how much text is left and where the cursor is,
// through the walk's own `Debug`, and never a parameter's name or value: not as
// text and not as the decimal list a derived `Debug` of its bytes prints,
// compact or pretty. Both grammars are walked, and the markers are in the input
// and are what the walk hands back, so the check is not vacuous.
#[test]
fn debug_of_a_media_type_parameter_walk_prints_no_parameter_byte() {
  use crate::debug_probe::{Rendered, assert_withholds_all};

  let value: &[u8] = b"text/plain; boundary=BOUNDARY-MARKER; charset=\"CHARSET-MARKER\"";
  let markers = ["BOUNDARY-MARKER", "CHARSET-MARKER"];

  // RFC 9110 §5.6.6's grammar.
  let media = media_type(value).unwrap();
  let params = media.params();
  assert!(matches!(
    params.clone().next(),
    Some(Ok((b"boundary", ParamValue::Token(b"BOUNDARY-MARKER"))))
  ));
  assert_withholds_all(&params, value, &markers);
  let MediaTypeParamsInner::Http(walk) = &params.0 else {
    panic!("a value read in the HTTP grammar walks in it");
  };
  assert_eq!(
    Rendered::debug(&params).as_str(),
    Rendered::new(format_args!("MediaTypeParams {{ http: {walk:?}, .. }}")).as_str()
  );
  assert!(
    Rendered::debug(&params)
      .as_str()
      .starts_with("MediaTypeParams { http: ParamIter { remaining_len: "),
    "{}",
    Rendered::debug(&params).as_str()
  );

  // RFC 2045 §5.1's grammar.
  let media = mime_content_type(value).unwrap();
  let params = media.params();
  assert!(matches!(
    params.clone().next(),
    Some(Ok((b"boundary", ParamValue::Token(b"BOUNDARY-MARKER"))))
  ));
  assert_withholds_all(&params, value, &markers);
  let MediaTypeParamsInner::Mime(walk) = &params.0 else {
    panic!("a value read in the MIME grammar walks in it");
  };
  assert_eq!(
    Rendered::debug(&params).as_str(),
    Rendered::new(format_args!(
      "MediaTypeParams {{ mime: MimeParams {{ remaining_len: {}, done: false, .. }}, .. }}",
      walk.rest.len()
    ))
    .as_str()
  );

  // After the last parameter the walk is done in both.
  for media in [
    media_type(value).unwrap(),
    mime_content_type(value).unwrap(),
  ] {
    let mut params = media.params();
    while params.next().is_some() {}
    assert_withholds_all(&params, value, &markers);
    assert!(
      Rendered::debug(&params).as_str().contains("done: true"),
      "{}",
      Rendered::debug(&params).as_str()
    );
  }
}

#[test]
fn media_type_fused_singleton_bare_commas_and_precedence() {
  // Bare commas at start, middle, end, or behind a bounded parameter fault are
  // all `NotASingleton`.
  for value in [
    b",text/plain".as_slice(),
    b" , text/plain",
    b"text/plain,",
    b"text/plain, text/html",
    b"text/plain;charset=utf-8, text/html",
    b"text/plain;bad, text/html",
    b"bad, text/plain",
  ] {
    assert_eq!(
      media_type(value).err(),
      Some(MediaError::NotASingleton),
      "{value:?}"
    );
  }

  // A comma inside a valid quoted parameter value stays data, and empty
  // parameter slots remain legal under §5.6.6.
  let quoted = media_type(b"text/plain;;a=\"x,y\";").expect("valid quoted comma");
  assert_eq!((quoted.ty(), quoted.subtype()), ("text", "plain"));
  let mut params = quoted.params();
  assert!(matches!(
    params.next(),
    Some(Ok((b"a", ParamValue::Quoted(b"x,y"))))
  ));
  assert!(params.next().is_none());

  // An unbounded refusal whose trailing quoted string holds a comma reports the
  // parameter fault rather than `NotASingleton`.
  assert_eq!(
    media_type(b"text/plain;bad;c=\"d,e").err(),
    Some(MediaError::ValuelessParameter)
  );

  // Precedence: `InvalidQuotedByte` beats both `NotASingleton` and
  // `NotAMediaType`, while `NotAMediaType` beats parameter faults and
  // `UnterminatedQuotedString`.
  assert_eq!(
    media_type(b"bad;a=\"\x00\"").err(),
    Some(MediaError::Parameters(ListError::InvalidQuotedByte))
  );
  assert_eq!(
    media_type(b"text/plain;a=\"\x00\", text/html").err(),
    Some(MediaError::Parameters(ListError::InvalidQuotedByte))
  );
  assert_eq!(
    media_type(b"bad;charset").err(),
    Some(MediaError::NotAMediaType)
  );
  assert_eq!(
    media_type(b"bad;a=\"open").err(),
    Some(MediaError::NotAMediaType)
  );
  assert_eq!(media_type(b"").err(), Some(MediaError::NotAMediaType));
  assert_eq!(media_type(b" \t ").err(), Some(MediaError::NotAMediaType));

  // A parameter `NotAToken` stays `Parameters(NotAToken)`, not `NotAMediaType`.
  assert_eq!(
    media_type(b"text/plain;a=foo bar").err(),
    Some(MediaError::Parameters(ListError::NotAToken))
  );
  assert_eq!(
    media_type(b"text/plain;a=\"unterm, text/html").err(),
    Some(MediaError::Parameters(ListError::UnterminatedQuotedString))
  );
}

fn assert_param_item_eq(
  lhs: Option<Result<(&[u8], ParamValue<'_>), ListError>>,
  rhs: Option<Result<(&[u8], ParamValue<'_>), ListError>>,
  ctx: &[u8],
) {
  match (lhs, rhs) {
    (None, None) => {}
    (Some(Err(a)), Some(Err(b))) => assert_eq!(a, b, "param err mismatch on {ctx:?}"),
    (Some(Ok((na, va))), Some(Ok((nb, vb)))) => {
      assert_eq!(na, nb, "param name mismatch on {ctx:?}");
      match (va, vb) {
        (ParamValue::None, ParamValue::None) => {}
        (ParamValue::Token(a), ParamValue::Token(b)) => {
          assert_eq!(a, b, "param token value mismatch on {ctx:?}");
        }
        (ParamValue::Quoted(a), ParamValue::Quoted(b)) => {
          assert_eq!(a, b, "param quoted value mismatch on {ctx:?}");
        }
        _ => panic!("param value kind mismatch on {ctx:?}: {va:?} vs {vb:?}"),
      }
    }
    _ => panic!("param item mismatch on {ctx:?}: {lhs:?} vs {rhs:?}"),
  }
}

fn check_media_type_diff(v: &[u8]) -> (bool, bool) {
  let used_fast = try_media_type_fast(v).is_some();
  let fast = media_type(v);
  let slow = media_type_slow(v);
  match (fast, slow) {
    (Err(fe), Err(se)) => {
      assert_eq!(fe, se, "media_type error mismatch on {v:?}");
      assert!(!used_fast, "fast path succeeded on slow error for {v:?}");
      (false, used_fast)
    }
    (Ok(fm), Ok(sm)) => {
      assert_eq!(fm.ty(), sm.ty, "media_type ty mismatch on {v:?}");
      assert_eq!(
        fm.subtype(),
        sm.subtype,
        "media_type subtype mismatch on {v:?}"
      );
      let mut fp = fm.params();
      let mut sp = sm.params.iter();
      loop {
        let fi = fp.next();
        let si = sp.next();
        let done = fi.is_none() && si.is_none();
        assert_param_item_eq(fi, si, v);
        if done {
          break;
        }
      }
      (true, used_fast)
    }
    (Ok(_), Err(se)) => panic!("media_type accepted what slow refused ({se:?}) on {v:?}"),
    (Err(fe), Ok(_)) => panic!("media_type refused ({fe:?}) what slow accepted on {v:?}"),
  }
}

fn split_accept_lines<'a>(raw: &'a [u8], out: &mut [&'a [u8]; 32]) -> usize {
  let mut count = 0usize;
  let mut start = 0usize;
  for (i, &b) in raw.iter().enumerate() {
    if b == b'\n' && count + 1 < out.len() {
      out[count] = &raw[start..i];
      count += 1;
      start = i + 1;
    }
  }
  out[count] = &raw[start..];
  count + 1
}

fn check_accept_diff(lines: &[&[u8]]) -> (u64, u64) {
  let mut fast = accept(lines.iter().copied());
  let mut slow_members = parameterised_list_raw(
    lines.iter().copied(),
    is_media_name,
    MEDIA_PARAMETERS,
    MEDIA_VALUELESS,
  );
  let ctx = lines.first().copied().unwrap_or_default();
  let mut slow_done = false;
  let mut ok_ranges = 0u64;
  let mut err_ranges = 0u64;
  loop {
    let f_item = fast.next();
    let s_item = if slow_done {
      None
    } else {
      match slow_members.next() {
        None => None,
        Some(Ok(member)) => match range_from(member) {
          Ok(range) => Some(Ok((range, member))),
          Err(err) => {
            slow_done = true;
            Some(Err(err))
          }
        },
        Some(Err(ListError::NotAToken)) => {
          slow_done = true;
          Some(Err(MediaError::NotAMediaType))
        }
        Some(Err(other)) => {
          slow_done = true;
          Some(Err(MediaError::from(other)))
        }
      }
    };
    match (f_item, s_item) {
      (None, None) => break,
      (Some(Err(fe)), Some(Err(se))) => {
        assert_eq!(fe, se, "accept error mismatch on {lines:?}");
        err_ranges += 1;
      }
      (Some(Ok(fr)), Some(Ok((sr, member)))) => {
        assert_eq!(fr.ty(), sr.ty(), "accept ty mismatch on {lines:?}");
        assert_eq!(
          fr.subtype(),
          sr.subtype(),
          "accept subtype mismatch on {lines:?}"
        );
        assert_eq!(
          fr.weight(),
          sr.weight(),
          "accept weight mismatch on {lines:?}"
        );
        let mut fp = fr.params();
        let mut sp = sr.params();
        let mut mp = member
          .params()
          .filter(|item| !matches!(item, Ok((name, _)) if name.eq_ignore_ascii_case(b"q")));
        loop {
          let fi = fp.next();
          let si = sp.next();
          let mi = mp.next();
          let done = fi.is_none() && si.is_none() && mi.is_none();
          assert_param_item_eq(fi, si, ctx);
          assert_param_item_eq(fi, mi, ctx);
          if done {
            break;
          }
        }
        ok_ranges += 1;
      }
      (Some(Ok(fr)), Some(Err(se))) => {
        panic!("accept yielded Ok({fr:?}) while slow yielded Err({se:?}) on {lines:?}")
      }
      (Some(Err(fe)), Some(Ok((sr, _)))) => {
        panic!("accept yielded Err({fe:?}) while slow yielded Ok({sr:?}) on {lines:?}")
      }
      (Some(fi), None) => {
        panic!("accept yielded extra item {fi:?} after slow ended on {lines:?}")
      }
      (None, Some(_)) => {
        panic!("accept ended early while slow still had an item on {lines:?}")
      }
    }
  }
  assert!(
    fast.next().is_none(),
    "accept did not stay fused on {lines:?}"
  );
  (ok_ranges, err_ranges)
}

fn diff_xorshift(state: &mut u64) -> u64 {
  let mut x = *state;
  x ^= x << 13;
  x ^= x >> 7;
  x ^= x << 17;
  *state = x;
  x
}

// Exhaustive differential check tying `media_type`'s inline fast paths
// (`try_media_type_fast`, `try_media_params_rest`, `try_media_params_fast`,
// `ParamIter` inline spans) directly to `media_type_slow` (`singleton_member`
// + canonical `ParamIter`) over special-byte alphabets and prefixes covering
// 0, 1, 2, and 3+ parameter positions and open quoted-strings.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn media_type_fast_matches_slow_over_exhaustive_corpus() {
  const MT_CORE: &[u8] = b"a/;=,\" \\";
  const MT_EXT: &[u8] = b"a/;=,\" \\\x01\x7f\tq";
  const MT_SHORT: &[u8] = b"a/;=,\"\x01";
  const MT_QUOTED: &[u8] = b"a\"\\,\x01\x7f\t\x80";
  const PREFIXES: &[&[u8]] = &[b"", b"a/a;", b"a/a;a=\"", b"a/a;a=a;", b"a/a;b=c;d=e;"];
  const MAX_CORE: usize = if cfg!(miri) { 2 } else { 5 };
  const MAX_EXT: usize = if cfg!(miri) { 2 } else { 4 };
  const MAX_SHORT: usize = if cfg!(miri) { 2 } else { 6 };
  const MAX_QUOTED: usize = if cfg!(miri) { 2 } else { 5 };

  let mut buf = [0u8; 32];
  let mut total = 0u64;
  let mut ok_count = 0u64;
  let mut err_count = 0u64;
  let mut fast_hits = 0u64;
  let mut slow_hits = 0u64;

  let mut run_suite = |prefix: &[u8], alphabet: &[u8], max_len: usize| {
    let plen = prefix.len();
    buf[..plen].copy_from_slice(prefix);
    let base = alphabet.len() as u64;
    for len in 0..=max_len {
      let count = base.pow(len as u32);
      for mut index in 0..count {
        for slot in &mut buf[plen..plen + len] {
          *slot = alphabet[(index % base) as usize];
          index /= base;
        }
        let (is_ok, used_fast) = check_media_type_diff(&buf[..plen + len]);
        total += 1;
        if is_ok {
          ok_count += 1;
        } else {
          err_count += 1;
        }
        if used_fast {
          fast_hits += 1;
        } else {
          slow_hits += 1;
        }
      }
    }
  };

  for &prefix in PREFIXES {
    run_suite(prefix, MT_CORE, MAX_CORE);
    run_suite(prefix, MT_EXT, MAX_EXT);
  }
  run_suite(b"a/a;", MT_SHORT, MAX_SHORT);
  run_suite(b"a/a;a=\"", MT_QUOTED, MAX_QUOTED);

  assert!(total > 0);
  assert!(ok_count > 0 && err_count > 0);
  assert!(fast_hits > 0 && slow_hits > 0);
}

// Exhaustive differential check tying `accept`'s single-pass fast path
// (`try_accept_range_fast`, `MediaRangeParams`, `scan_validated_param_skip_q`)
// to `ParameterisedList` + `range_from` and canonical `ListMember::params`
// across both single-line and multi-line (`\n`-split) inputs.
#[test]
#[cfg_attr(miri, ignore = "corpus-sized")]
fn accept_fast_matches_slow_over_exhaustive_corpus() {
  const ACC_STRUCT: &[u8] = b"a/;=,\" \\\n";
  const ACC_WEIGHT: &[u8] = b"qQ01.*=;, \"\\\n";
  const ACC_EXT: &[u8] = b"a/;=,\" \\\x01\x7f\tq*\n";
  const ACC_MULTI: &[u8] = b"a/;=,\"q0\n";
  const ACC_RAND: &[u8] = b"ab*/;=,\" \\\x01\x7f\t\x80qQ0159.\n";

  const STRUCT_PREFIXES: &[&[u8]] = &[b"", b"a/a;", b"a/a;a=\"", b"a/a;a=a;", b"a/a;b=c;d=e;"];
  const WEIGHT_PREFIXES: &[&[u8]] = &[
    b"a/a;q=",
    b"*/*;Q=0",
    b"a/a;q=1;",
    b"a/a;b=c;d=e;q=",
    b"a/a;a=1;q=0.5;b=2;",
  ];
  const EXT_PREFIXES: &[&[u8]] = &[b"", b"a/a;", b"a/a;q=", b"a/a;b=c;d=e;"];

  const MAX_STRUCT: usize = if cfg!(miri) { 2 } else { 4 };
  const MAX_WEIGHT: usize = if cfg!(miri) { 2 } else { 4 };
  const MAX_EXT: usize = if cfg!(miri) { 2 } else { 3 };
  const MAX_MULTI: usize = if cfg!(miri) { 2 } else { 5 };
  const RAND_CASES: usize = if cfg!(miri) { 100 } else { 10_000 };

  let mut buf = [0u8; 32];
  let mut total = 0u64;
  let mut ok_ranges = 0u64;
  let mut err_ranges = 0u64;
  let mut multi_line = 0u64;

  let mut run_suite = |prefix: &[u8], alphabet: &[u8], max_len: usize| {
    let plen = prefix.len();
    buf[..plen].copy_from_slice(prefix);
    let base = alphabet.len() as u64;
    for len in 0..=max_len {
      let count = base.pow(len as u32);
      for mut index in 0..count {
        for slot in &mut buf[plen..plen + len] {
          *slot = alphabet[(index % base) as usize];
          index /= base;
        }
        let mut line_slots: [&[u8]; 32] = [&[]; 32];
        let nlines = split_accept_lines(&buf[..plen + len], &mut line_slots);
        if nlines > 1 {
          multi_line += 1;
        }
        let (ok, err) = check_accept_diff(&line_slots[..nlines]);
        total += 1;
        ok_ranges += ok;
        err_ranges += err;
      }
    }
  };

  for &prefix in STRUCT_PREFIXES {
    run_suite(prefix, ACC_STRUCT, MAX_STRUCT);
  }
  for &prefix in WEIGHT_PREFIXES {
    run_suite(prefix, ACC_WEIGHT, MAX_WEIGHT);
  }
  for &prefix in EXT_PREFIXES {
    run_suite(prefix, ACC_EXT, MAX_EXT);
  }
  run_suite(b"a/a;", ACC_MULTI, MAX_MULTI);

  let mut state = 0x2026_1223_9110_8201u64;
  for _ in 0..RAND_CASES {
    let len = 6 + (diff_xorshift(&mut state) % 24) as usize;
    for slot in &mut buf[..len] {
      *slot = ACC_RAND[(diff_xorshift(&mut state) % ACC_RAND.len() as u64) as usize];
    }
    let mut line_slots: [&[u8]; 32] = [&[]; 32];
    let nlines = split_accept_lines(&buf[..len], &mut line_slots);
    if nlines > 1 {
      multi_line += 1;
    }
    let (ok, err) = check_accept_diff(&line_slots[..nlines]);
    total += 1;
    ok_ranges += ok;
    err_ranges += err;
  }

  assert!(total > 0);
  assert!(ok_ranges > 0 && err_ranges > 0);
  assert!(multi_line > 0);
}

/// Tests that collect into a `Vec`: gated to the tiers that have a heap, since
/// the bare `no_std` tier has neither an allocator nor the `alloc as std` alias.
#[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
mod heap {
  use crate::{grammar::ParamValue, media::*};
  use std::vec::Vec;

  #[test]
  fn the_two_wildcard_shapes_report_none() {
    let mut it = accept([b"*/*, text/*, text/plain".as_slice()]);
    let all = it.by_ref().map(|r| r.expect("valid")).collect::<Vec<_>>();
    assert_eq!(
      all.first().map(|r| (r.ty(), r.subtype())),
      Some((None, None))
    );
    assert_eq!(
      all.get(1).map(|r| (r.ty(), r.subtype())),
      Some((Some("text"), None))
    );
    assert_eq!(
      all.get(2).map(|r| (r.ty(), r.subtype())),
      Some((Some("text"), Some("plain")))
    );
  }

  #[test]
  fn q_is_weight_wherever_it_appears_and_in_whatever_case() {
    // RFC 9110 §12.5.1: "Recipients SHOULD process any parameter named "q" as
    // weight, regardless of parameter ordering." §12.4.2 names it "q"
    // (case-insensitive).
    for line in [
      b"text/html;q=0.5;level=3".as_slice(),
      b"text/html;level=3;q=0.5",
      b"text/html;Q=0.5;level=3",
      b"text/html;level=3;q=\"0.5\"",
    ] {
      let r = accept([line]).next().expect("one").expect("valid");
      assert_eq!(r.weight(), Weight(500), "{:?}", line);
      let names = r.params().map(|p| p.expect("ok").0).collect::<Vec<_>>();
      assert_eq!(names, [b"level".as_slice()], "{:?}", line);
    }
  }

  #[test]
  fn fast_inline_and_tail_params_preserve_order_and_edge_cases() {
    // 0, 1, 2, 3, and 4 parameters on `media_type` including empty quotes,
    // escapes, empty `;` slots, and `obs-text` inside a quoted value.
    let mt = media_type(b"text/plain;; a=\"\"; b=\"x\\\"y\x80\"; c=three; d=four; ;")
      .expect("valid media type");
    assert_eq!((mt.ty(), mt.subtype()), ("text", "plain"));
    let got: Vec<(&[u8], bool, &[u8])> = mt
      .params()
      .map(|p| match p.expect("ok") {
        (n, ParamValue::Token(v)) => (n, false, v),
        (n, ParamValue::Quoted(v)) => (n, true, v),
        _ => panic!("unexpected ParamValue"),
      })
      .collect();
    assert_eq!(
      got,
      [
        (b"a".as_slice(), true, b"".as_slice()),
        (b"b".as_slice(), true, b"x\\\"y\x80".as_slice()),
        (b"c".as_slice(), false, b"three".as_slice()),
        (b"d".as_slice(), false, b"four".as_slice()),
      ]
    );

    // Mixed `q` before, between, and after 3+ non-`q` params in `accept`,
    // plus `obs-text` on the same Accept line (falls back from line-wide UTF-8).
    let line = b"text/html; a=1; q=0.2; b=\"x,y\x80\"; c=3; Q=0.75; d=4, \
      application/json; q=0.; v=1, \
      */*; q=1.000";
    let ranges: Vec<_> = accept([line.as_slice()])
      .map(|r| r.expect("valid range"))
      .collect();
    assert_eq!(ranges.len(), 3);
    assert_eq!(
      (ranges[0].ty(), ranges[0].subtype()),
      (Some("text"), Some("html"))
    );
    assert_eq!(ranges[0].weight(), Weight(750));
    let p0: Vec<&[u8]> = ranges[0].params().map(|p| p.expect("ok").0).collect();
    assert_eq!(
      p0,
      [
        b"a".as_slice(),
        b"b".as_slice(),
        b"c".as_slice(),
        b"d".as_slice()
      ]
    );
    assert_eq!(ranges[1].weight(), Weight::ZERO);
    let p1: Vec<&[u8]> = ranges[1].params().map(|p| p.expect("ok").0).collect();
    assert_eq!(p1, [b"v".as_slice()]);
    assert_eq!((ranges[2].ty(), ranges[2].subtype()), (None, None));
    assert_eq!(ranges[2].weight(), Weight::ONE);
    assert_eq!(ranges[2].params().count(), 0);

    // Inline first-parameter fast path into `try_media_params_rest` (2+ params
    // and trailing `;`) as well as empty `;` with trailing OWS.
    let multi = media_type(b"text/plain; a=1; b=\"two\"; c=3; d=4;").expect("valid multi");
    let multi_names: Vec<&[u8]> = multi.params().map(|p| p.expect("ok").0).collect();
    assert_eq!(
      multi_names,
      [
        b"a".as_slice(),
        b"b".as_slice(),
        b"c".as_slice(),
        b"d".as_slice()
      ]
    );
    assert_eq!(
      media_type(b"text/plain; a=1;")
        .expect("trailing semi")
        .params()
        .count(),
      1
    );
    assert_eq!(
      media_type(b"text/plain;  ")
        .expect("empty semi ows")
        .params()
        .count(),
      0
    );

    // Slow-path `range_from` (triggered by quoted `q="0.6"`) uses unindexed
    // `MediaRangeParams` + `scan_validated_param_skip_q` and must still skip
    // quoted `q` while preserving order of surrounding parameters.
    let quoted_q = accept([b"text/html; a=1; q=\"0.6\"; b=\"two\"".as_slice()])
      .next()
      .expect("one range")
      .expect("valid range");
    assert_eq!(quoted_q.weight(), Weight(600));
    let qp: Vec<(&[u8], bool, &[u8])> = quoted_q
      .params()
      .map(|p| match p.expect("ok") {
        (n, ParamValue::Token(v)) => (n, false, v),
        (n, ParamValue::Quoted(v)) => (n, true, v),
        _ => panic!("unexpected ParamValue"),
      })
      .collect();
    assert_eq!(
      qp,
      [
        (b"a".as_slice(), false, b"1".as_slice()),
        (b"b".as_slice(), true, b"two".as_slice()),
      ]
    );

    // Parameter slice longer than `FAST_MAX_LEN` (> 65534 bytes) falls back
    // cleanly from inline `u16` spans without truncating or panicking.
    let mut huge = Vec::with_capacity(70_000);
    huge.extend_from_slice(b"text/plain; a=\"");
    huge.resize(huge.len() + 66_000, b'x');
    huge.extend_from_slice(b"\"; b=end");
    let big_mt = media_type(&huge).expect("valid huge media type");
    let big_params: Vec<(&[u8], usize)> = big_mt
      .params()
      .map(|p| match p.expect("ok") {
        (n, ParamValue::Quoted(v)) | (n, ParamValue::Token(v)) => (n, v.len()),
        _ => panic!("unexpected ParamValue"),
      })
      .collect();
    assert_eq!(
      big_params,
      [(b"a".as_slice(), 66_000), (b"b".as_slice(), 3)]
    );
  }

  #[test]
  #[cfg_attr(
    miri,
    ignore = "65 KiB boundary sweep is covered natively and exercises no unsafe code"
  )]
  fn fast_max_len_edges_match_slow_for_media_type_and_accept() {
    let limit = crate::grammar::FAST_MAX_LEN;
    for param_len in (limit - 4)..=(limit + 4) {
      // Three non-q parameters plus a q weight crossing the `FAST_MAX_LEN` u16 span edge.
      let mut buf = Vec::with_capacity(param_len + 32);
      buf.extend_from_slice(b"text/plain;a=\"");
      let fill = param_len.saturating_sub(b"a=\"\";b=c;q=0.5;d=e".len());
      buf.resize(buf.len() + fill, b'x');
      buf.extend_from_slice(b"\";b=c;q=0.5;d=e");

      let (is_ok, _) = super::check_media_type_diff(&buf);
      assert!(is_ok, "expected valid media_type at param_len={param_len}");

      let (ok_ranges, err_ranges) = super::check_accept_diff(&[buf.as_slice()]);
      assert_eq!((ok_ranges, err_ranges), (1, 0), "param_len={param_len}");
    }
  }
}
