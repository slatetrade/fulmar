//! The calls that `ci/blocked_reads.py` goes through, instruction by instruction.
//!
//! Each case is a function of its own, because the script stops at its entry. It lets the
//! first calls pass, so that whatever happens only once has happened.

use std::hint::black_box;

use h1_proto::{
  BodyPlan, Client, Connection, General, HeaderSlots, Item, ParseOptions, Server, StartLine,
  Target, parse_request_head_into, parse_response_head_into,
};

/// Short, because the shortest heads feel a wait most.
const REQUEST: &[u8] = b"GET /v1/health HTTP/1.1\r\nHost: api.example.com\r\n\
  Accept: application/json\r\nConnection: keep-alive\r\nX-Id: 42\r\n\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
  Content-Length: 2\r\nConnection: keep-alive\r\n\r\n";

const WITH_BODY: &[u8] = b"POST /v1/items HTTP/1.1\r\nHost: api.example.com\r\n\
  Content-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";

/// Too short for the index, so that the exact path reads it.
const SHORT: &[u8] = b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAccept: */*\r\n\r\n";

type Slots = HeaderSlots<64>;

#[inline(never)]
fn stateless_request(input: &[u8], slots: &mut Slots) -> usize {
  let Ok(Some(head)) = parse_request_head_into(input, slots, ParseOptions::strict()) else {
    return 0;
  };
  let line = head.method_bytes().len() + head.target_bytes().len();
  let fields = head.headers();
  fields.fold(head.consumed() + line, |sum, field| {
    sum + field.name_bytes().len() + field.value().len()
  })
}

#[inline(never)]
fn stateless_response(input: &[u8], slots: &mut Slots) -> usize {
  let Ok(Some(head)) = parse_response_head_into(input, slots, ParseOptions::strict()) else {
    return 0;
  };
  let line = usize::from(head.status_line().code) + head.status_line().reason.len();
  let fields = head.headers();
  fields.fold(head.consumed() + line, |sum, field| {
    sum + field.name_bytes().len() + field.value().len()
  })
}

/// What a driver takes from the first item of a head.
macro_rules! read_head {
  ($items:expr, $line:pat => $sum:expr) => {{
    let mut items = $items;
    match items.next() {
      Ok(Some(Item::Head {
        view, line: $line, ..
      })) => view
        .headers()
        .fold($sum, |sum, (name, value)| sum + name.len() + value.len()),
      _ => 0,
    }
  }};
}

#[inline(never)]
fn connection_request(input: &[u8], connection: &mut Connection<Server, General>) -> usize {
  read_head!(connection.handle(input), StartLine::Request(line) => line.method.len())
}

#[inline(never)]
fn connection_request_into(
  input: &[u8],
  slots: &mut Slots,
  connection: &mut Connection<Server, General>,
) -> usize {
  let items = connection.handle_into(input, slots);
  read_head!(items, StartLine::Request(line) => line.method.len())
}

#[inline(never)]
fn connection_response(input: &[u8], connection: &mut Connection<Client, General>) -> usize {
  read_head!(connection.handle(input), StartLine::Status(line) => usize::from(line.code))
}

/// Every item of a request: its head, its body, and that it is complete.
#[inline(never)]
fn connection_items(input: &[u8], connection: &mut Connection<Server, General>) -> usize {
  let mut items = connection.handle(input);
  let mut read = 0;
  while let Ok(Some(item)) = items.next() {
    read += match item {
      Item::BodyChunk { data, .. } => data.len(),
      _ => 1,
    };
  }
  read
}

/// Writes 16 bytes in two halves and copies them whole. The script has to find that.
#[inline(never)]
fn canary(halves: &mut [u64; 2], copy: &mut [u64; 2], value: u64) -> usize {
  let [low, high] = black_box(&mut *halves);
  *low = value;
  *black_box(high) = value;
  *copy = *black_box(&*halves);
  0
}

/// A client that waits for the response to its request.
fn waiting_client() -> Connection<Client, General> {
  let mut connection = Connection::new();
  let target = Target::Origin {
    path_and_query: "/",
  };
  let fields: &[(&str, &[u8])] = &[("Host", b"api.example.com")];
  let sent = connection.open_request("GET", &target, fields, BodyPlan::None, &mut [0; 128]);
  sent.expect("a request that is well formed");
  connection
}

fn main() {
  let mut arguments = std::env::args().skip(1);
  let case = arguments.next().unwrap_or_default();
  let request = match arguments.next().as_deref() {
    Some("short") => SHORT,
    _ => REQUEST,
  };
  let mut slots = Box::new(Slots::new());
  for n in 0..8 {
    let request = black_box(request);
    let response = black_box(RESPONSE);
    let read = match case.as_str() {
      "stateless_request" => stateless_request(request, &mut slots),
      "stateless_response" => stateless_response(response, &mut slots),
      "connection_request" => connection_request(request, &mut Connection::new()),
      "connection_request_into" => {
        connection_request_into(request, &mut slots, &mut Connection::new())
      }
      "connection_response" => connection_response(response, &mut waiting_client()),
      "connection_items" => connection_items(black_box(WITH_BODY), &mut Connection::new()),
      "canary" => canary(&mut [0; 2], black_box(&mut [0; 2]), n),
      _ => panic!("no such case: {case:?}"),
    };
    assert!(read != 0 || case == "canary", "{case} has read no head");
  }
}
