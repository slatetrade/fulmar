use super::*;
use proptest::{collection::vec, prelude::*, sample::select};
use std::collections::BTreeSet;

const NAMES: [&str; 6] = [
  "authorization",
  "content-type",
  "x-a",
  "x-b",
  "x-key",
  "set-cookie",
];

/// What `Fields` has to be: a list of lines, and the names with a mark.
#[derive(Default)]
struct Plain {
  lines: Vec<(String, Vec<u8>)>,
  marked: BTreeSet<String>,
}

impl Plain {
  fn set(&mut self, name: &str, value: &[u8]) {
    match self.lines.iter().position(|(known, _)| known == name) {
      Some(first) => {
        self.lines[first].1 = value.to_vec();
        let mut at = 0;
        self.lines.retain(|(known, _)| {
          at += 1;
          at <= first + 1 || known != name
        });
      }
      None => self.lines.push((name.to_owned(), value.to_vec())),
    }
  }

  fn is_marked(&self, name: &str) -> bool {
    let from_the_start = [
      "authorization",
      "proxy-authorization",
      "cookie",
      "set-cookie",
    ];
    from_the_start.contains(&name) || self.marked.contains(name)
  }
}

#[derive(Clone, Debug)]
enum Op {
  Append(String, Vec<u8>),
  Set(String, Vec<u8>),
  Remove(String),
  Mark(String),
  Clear,
}

/// One of the names, with each letter in either case.
fn name() -> impl Strategy<Value = String> {
  (select(NAMES.to_vec()), any::<u32>()).prop_map(|(name, upper)| {
    let in_case = |(at, letter): (usize, char)| {
      if (upper >> at) & 1 == 1 {
        letter.to_ascii_uppercase()
      } else {
        letter
      }
    };
    name.chars().enumerate().map(in_case).collect()
  })
}

/// Any value that a field can have.
fn value() -> impl Strategy<Value = Vec<u8>> {
  let byte = prop_oneof![
    6 => b'!'..=b'~',
    2 => 0x80..=0xffu8,
    1 => Just(b' '),
    1 => Just(b'\t'),
  ];
  vec(byte, 0..40).prop_map(|value| grammar::trim_ows(&value).to_vec())
}

fn op() -> impl Strategy<Value = Op> {
  prop_oneof![
    8 => (name(), value()).prop_map(|(name, value)| Op::Append(name, value)),
    8 => (name(), value()).prop_map(|(name, value)| Op::Set(name, value)),
    4 => name().prop_map(Op::Remove),
    2 => name().prop_map(Op::Mark),
    1 => Just(Op::Clear),
  ]
}

/// Compares every way to look at the two.
fn compare(fields: &Fields, plain: &Plain) {
  let lines: Vec<_> = fields
    .iter()
    .map(|line| {
      (
        line.name().to_owned(),
        line.value().to_vec(),
        line.is_sensitive(),
      )
    })
    .collect();
  let expected: Vec<_> = plain
    .lines
    .iter()
    .map(|(name, value)| (name.clone(), value.clone(), plain.is_marked(name)))
    .collect();
  assert_eq!(lines, expected);
  assert_eq!(fields.len(), expected.len());
  assert_eq!(fields.iter().len(), expected.len());
  assert_eq!(fields.is_empty(), expected.is_empty());

  for name in NAMES {
    let values: Vec<&[u8]> = plain
      .lines
      .iter()
      .filter(|(known, _)| known == name)
      .map(|(_, value)| value.as_slice())
      .collect();
    let single = match values.as_slice() {
      [] => Ok(None),
      [value] => Ok(Some(*value)),
      _ => Err(Repeated),
    };
    for name in [name.to_owned(), name.to_ascii_uppercase()] {
      assert_eq!(fields.get_all(&name).collect::<Vec<_>>(), values);
      assert_eq!(fields.get(&name), values.first().copied());
      assert_eq!(fields.get_single(&name), single);
      assert_eq!(fields.contains(&name), !values.is_empty());
    }
  }

  let entries: usize = fields.index.iter().map(Entry::len).sum();
  assert_eq!(fields.text.len(), entries, "there is a gap");
}

proptest! {
  #[test]
  fn fields_match_a_plain_list(ops in vec(op(), 0..60)) {
    let mut fields = Fields::new();
    let mut plain = Plain::default();
    for op in ops {
      match op {
        Op::Append(name, value) => {
          fields.append(&name, &value).unwrap();
          plain.lines.push((name.to_ascii_lowercase(), value));
        }
        Op::Set(name, value) => {
          fields.set(&name, &value).unwrap();
          plain.set(&name.to_ascii_lowercase(), &value);
        }
        Op::Remove(name) => {
          let before = plain.lines.len();
          plain.lines.retain(|(known, _)| *known != name.to_ascii_lowercase());
          assert_eq!(fields.remove(&name), before - plain.lines.len());
        }
        Op::Mark(name) => {
          fields.mark_sensitive(&name).unwrap();
          plain.marked.insert(name.to_ascii_lowercase());
        }
        Op::Clear => {
          fields.clear();
          plain = Plain::default();
        }
      }
      compare(&fields, &plain);
    }
  }
}

/// What was wrong, and where.
fn reason(result: Result<(), InvalidField>) -> (InvalidFieldKind, usize) {
  let error = result.unwrap_err();
  (error.kind(), error.at())
}

#[test]
fn a_refused_field_changes_nothing() {
  let mut fields = Fields::new();
  fields.append("x-a", "one").unwrap();
  fields.append("x-b", "two").unwrap();
  fields.append("x-a", "three").unwrap();
  fields.mark_sensitive("x-key").unwrap();
  let before = fields.clone();

  let long = "n".repeat(0x1_0000);
  for (name, value) in [
    ("", "x"),
    ("x a", "x"),
    ("x-a:", "x"),
    ("x-\u{e9}", "x"),
    ("x-a", "x\r\ny"),
    ("x-a", " x"),
    ("x-a", "x\t"),
    (long.as_str(), "x"),
  ] {
    let refused = reason(fields.append(name, value));
    assert_eq!(reason(fields.set(name, value)), refused);
    if refused.0 != InvalidFieldKind::Value && refused.0 != InvalidFieldKind::Space {
      assert_eq!(reason(fields.mark_sensitive(name)), refused);
    }
    assert!(fields.text == before.text, "{refused:?}");
    assert!(fields.iter().eq(before.iter()), "{refused:?}");
    assert_eq!((fields.len(), fields.marks), (before.len(), before.marks));
  }
}

#[test]
fn values_keep_their_bytes() {
  let all: Vec<u8> = (0x21..=0x7e).chain(0x80..=0xff).collect();
  for value in [&all[..], b"", b"a b\tc", b"\"quoted, twice\"", b"\xff \x80"] {
    let mut fields = Fields::new();
    fields.append("x-a", value).unwrap();
    assert_eq!(fields.get("x-a"), Some(value));
    fields.set("x-a", "another").unwrap();
    fields.set("x-a", value).unwrap();
    assert_eq!(fields.get("x-a"), Some(value));
  }
}

#[test]
fn space_cr_lf_and_nul_are_refused() {
  let mut fields = Fields::new();
  let mut add = |value: [u8; 3]| fields.append("x-a", value);

  for byte in [b'\r', b'\n', 0, 0x1f, 0x7f] {
    for at in 0..3 {
      let mut value = *b"abc";
      value[at] = byte;
      assert_eq!(reason(add(value)), (InvalidFieldKind::Value, at));
    }
  }
  for space in *b" \t" {
    let space_at = |at| (InvalidFieldKind::Space, at);
    assert_eq!(reason(add([space, b'b', b'c'])), space_at(0));
    assert_eq!(add([b'a', space, b'c']), Ok(()));
    assert_eq!(reason(add([b'a', b'b', space])), space_at(2));
  }
  // The first byte that is wrong is the one that is named.
  assert_eq!(reason(add(*b" \r ")), (InvalidFieldKind::Space, 0));
  assert_eq!(reason(add(*b"a\r ")), (InvalidFieldKind::Value, 1));

  for (name, at) in [("", 0), (":path", 0), ("x a", 1), ("x-a\n", 3)] {
    let name_at = (InvalidFieldKind::Name, at);
    assert_eq!(reason(fields.append(name, "x")), name_at);
  }
}

#[test]
fn a_field_that_is_set_for_ever_stays_small() {
  let mut fields = Fields::new();
  fields.append("host", "api.example").unwrap();
  fields.append("x-signature", "").unwrap();
  fields.append("accept", "*/*").unwrap();
  let around = fields.text.len();
  for turn in 0..100_000usize {
    let value = vec![b'v'; turn * 7_919 % 300];
    fields.set("x-signature", &value).unwrap();
    assert_eq!(fields.text.len(), around + value.len());
  }
  assert_eq!(fields.len(), 3);
  assert!(fields.text.capacity() < 3 * (around + 299));
}

#[test]
fn a_mark_belongs_to_its_name() {
  let marks = |fields: &Fields| -> Vec<bool> {
    let lines = fields.iter().filter(|line| line.name() == "x-key");
    lines.map(|line| line.is_sensitive()).collect()
  };
  let mut fields = Fields::new();

  // Before the first line, and for one that comes later.
  fields.mark_sensitive("X-Key").unwrap();
  assert!(fields.is_empty() && fields.iter().next().is_none());
  assert!(!fields.contains("x-key"));
  assert_eq!(fields.remove("x-key"), 0);
  fields.append("x-key", "1").unwrap();
  fields.append("x-other", "2").unwrap();
  fields.append("X-KEY", "3").unwrap();
  assert_eq!(marks(&fields), [true, true]);
  assert!(
    fields
      .iter()
      .all(|line| line.is_sensitive() == (line.name() == "x-key"))
  );

  // `set` and `remove` keep it.
  fields.set("x-key", "4").unwrap();
  assert_eq!(marks(&fields), [true]);
  assert_eq!(fields.remove("x-key"), 1);
  fields.append("x-key", "5").unwrap();
  assert_eq!(marks(&fields), [true]);

  // `clear` forgets it.
  fields.clear();
  fields.append("x-key", "6").unwrap();
  assert_eq!(marks(&fields), [false]);

  // Between two lines it reaches both, and to say it twice is to say it once.
  fields.mark_sensitive("x-key").unwrap();
  fields.mark_sensitive("X-Key").unwrap();
  fields.append("x-key", "7").unwrap();
  assert_eq!(marks(&fields), [true, true]);
  assert_eq!(fields.marks, 1);

  // Four names need none.
  for name in SENSITIVE {
    let name = str::from_utf8(name).unwrap();
    let mut fields = Fields::new();
    fields.append(&name.to_ascii_uppercase(), "x").unwrap();
    assert!(fields.iter().all(|line| line.is_sensitive()));
    fields.mark_sensitive(name).unwrap();
    assert_eq!(fields.marks, 0);
  }
}

#[test]
fn a_mark_that_came_with_a_line_stays_on_it() {
  let mut fields = Fields::new();
  for (value, sensitive) in [(b"1", true), (b"2", false), (b"3", true)] {
    fields.push(b"x-key", value, sensitive).unwrap();
  }
  assert_eq!(text(&fields), ["!x-key: 1", "x-key: 2", "!x-key: 3"]);
  assert_eq!(fields.marks, 0);

  // The values live as long as the fields, and the name need not.
  let values: Vec<_> = fields.get_all(&"x-key".to_ascii_uppercase()).collect();
  assert_eq!(values, [b"1", b"2", b"3"]);

  // By hand it is the name that is marked, and so the line between them too.
  let mut by_hand = fields.clone();
  by_hand.mark_sensitive("x-key").unwrap();
  assert_eq!(text(&by_hand), ["!x-key: 1", "!x-key: 2", "!x-key: 3"]);

  // `set` changes the first line, which keeps its mark. A later line has none.
  fields.set("x-key", "4").unwrap();
  assert_eq!(text(&fields), ["!x-key: 4"]);
  fields.append("x-key", "5").unwrap();
  assert_eq!(text(&fields), ["!x-key: 4", "x-key: 5"]);
}

/// The lines as text, a mark in front of the sensitive ones.
fn text(fields: &Fields) -> Vec<String> {
  let line = |line: Field<'_>| {
    let mark = if line.is_sensitive() { "!" } else { "" };
    format!("{mark}{}: {}", line.name(), line.value().escape_ascii())
  };
  fields.iter().map(line).collect()
}

#[test]
fn cookies_become_one_line_where_the_first_one_stood() {
  let mut fields = Fields::new();
  for (name, value) in [
    ("a", "1"),
    ("cookie", ""),
    ("cookie", "b=2"),
    ("x-key", "3"),
    ("Cookie", "c=4; d=5"),
    ("cookie", ""),
    ("e", ""),
    ("cookie", "f=6"),
    ("g", "7"),
  ] {
    fields.append(name, value).unwrap();
    // A mark is no line, but its name lies between the others.
    fields.mark_sensitive("x-key").unwrap();
  }
  fields.join_cookies().unwrap();
  let joined = [
    "a: 1",
    "!cookie: b=2; c=4; d=5; f=6",
    "!x-key: 3",
    "e: ",
    "g: 7",
  ];
  assert_eq!(text(&fields), joined);
  fields.join_cookies().unwrap();
  assert_eq!(text(&fields), joined);
  fields.append("x-key", "8").unwrap();
  assert_eq!(text(&fields).pop().unwrap(), "!x-key: 8");

  let mut none = Fields::new();
  none.append("a", "1").unwrap();
  none.join_cookies().unwrap();
  assert_eq!(text(&none), ["a: 1"]);
}

proptest! {
  #[test]
  fn cookies_are_joined_as_in_a_plain_list(
    input in vec((select(vec!["cookie", "a", "b", "mark"]), "[a-z=]{0,6}"), 0..40),
  ) {
    let mut fields = Fields::new();
    let mut plain: Vec<(&str, String)> = Vec::new();
    for (name, value) in &input {
      if *name == "mark" {
        fields.mark_sensitive("a").unwrap();
        continue;
      }
      fields.append(name, value).unwrap();
      let first = plain.iter_mut().find(|(known, _)| *name == "cookie" && *known == "cookie");
      match first {
        Some((_, all)) if !all.is_empty() && !value.is_empty() => {
          all.push_str("; ");
          all.push_str(value);
        }
        Some((_, all)) => all.push_str(value),
        None => plain.push((*name, value.clone())),
      }
    }
    let capacity = (fields.text.capacity(), fields.index.capacity());
    fields.join_cookies().unwrap();
    let joined: Vec<_> = fields
      .iter()
      .map(|line| (line.name(), String::from_utf8(line.value().to_vec()).unwrap()))
      .collect();
    prop_assert_eq!(joined, plain);
    prop_assert_eq!((fields.text.capacity(), fields.index.capacity()), capacity);
    let entries: usize = fields.index.iter().map(Entry::len).sum();
    prop_assert_eq!(fields.text.len(), entries);
  }
}

#[test]
fn the_index_says_what_it_cannot_count() {
  let too_long = |name, value| {
    let entry = Entry::new(Kind::Line, name, value);
    reason(entry.map(|_| ()))
  };
  let last = |at| (InvalidFieldKind::TooLong, at);
  assert_eq!(too_long(0x1_0000, 0), last(0xffff));
  assert_eq!(too_long(1, 0x1_0000_0000), last(0xffff_ffff));
  assert!(Entry::new(Kind::Line, 0xffff, 0xffff_ffff).is_ok());
  assert_eq!(size_of::<Entry>(), 8);
}
