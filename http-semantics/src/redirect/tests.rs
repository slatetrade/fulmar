use super::{NextMethod::*, *};

/// Each name in three spellings.
type Spelled = [&'static str; 3];

// The status, and what follows it for GET and HEAD, for POST and for any other
// method.
#[test]
fn every_cell_of_the_method_table() {
  let rows = [
    (299, None, None, None),
    (300, None, None, None),
    (301, Some(Same), Some(Get), Some(Same)),
    (302, Some(Same), Some(Get), Some(Same)),
    (303, Some(Same), Some(Get), Some(Get)),
    (304, None, None, None),
    (305, None, None, None),
    (306, None, None, None),
    (307, Some(Same), Some(Same), Some(Same)),
    (308, Some(Same), Some(Same), Some(Same)),
    (309, None, None, None),
    (310, None, None, None),
  ];
  for (status, get_and_head, post, other) in rows {
    for method in ["GET", "HEAD"] {
      assert_eq!(
        method_after(status, method),
        get_and_head,
        "{status} {method}"
      );
    }
    assert_eq!(method_after(status, "POST"), post, "{status}");
    // The methods are compared byte for byte, so another case of one of the
    // three above is another method.
    for method in [
      "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "PROPFIND", "get", "head", "post",
      "Post", "POST ", "",
    ] {
      assert_eq!(method_after(status, method), other, "{status} {method:?}");
    }
  }
}

#[test]
fn no_status_outside_the_redirects_is_followed() {
  for status in 0..=u16::MAX {
    let followed = [301, 302, 303, 307, 308].contains(&status);
    assert_eq!(method_after(status, "GET").is_some(), followed, "{status}");
  }
}

/// What `keeps_field` answers for each name: to the same origin and to another,
/// with the same method, then the same pair with GET.
fn check(names: &[Spelled], same: [bool; 2], get: [bool; 2]) {
  for name in names.iter().flatten() {
    let answers = |next| {
      [
        keeps_field(name, true, next),
        keeps_field(name, false, next),
      ]
    };
    assert_eq!(answers(Same), same, "{name:?} with the same method");
    assert_eq!(answers(Get), get, "{name:?} with GET");
  }
}

#[test]
fn what_is_of_the_origin_goes_to_no_other() {
  let names = [
    ["authorization", "Authorization", "AUTHORIZATION"],
    ["cookie", "Cookie", "cOOKIE"],
    [
      "proxy-authorization",
      "Proxy-Authorization",
      "PROXY-AUTHORIZATION",
    ],
    ["host", "Host", "HOST"],
    ["origin", "Origin", "oriGIN"],
    ["referer", "Referer", "REFERER"],
  ];
  check(&names, [true, false], [true, false]);
}

#[test]
fn what_is_of_the_content_does_not_go_with_get() {
  let names = [
    ["content-type", "Content-Type", "CONTENT-TYPE"],
    ["content-length", "Content-Length", "cONTENT-lENGTH"],
    ["content-encoding", "Content-Encoding", "CONTENT-ENCODING"],
    ["content-language", "Content-Language", "Content-LANGUAGE"],
    ["content-location", "Content-Location", "CONTENT-Location"],
    [
      "content-disposition",
      "Content-Disposition",
      "CONTENT-DISPOSITION",
    ],
    ["content-digest", "Content-Digest", "CONTENT-DIGEST"],
    ["content-", "Content-", "CONTENT-"],
    ["digest", "Digest", "DIGEST"],
    ["repr-digest", "Repr-Digest", "REPR-DIGEST"],
    ["last-modified", "Last-Modified", "LAST-MODIFIED"],
    ["expect", "Expect", "EXPECT"],
    ["trailer", "Trailer", "TRAILER"],
    [
      "transfer-encoding",
      "Transfer-Encoding",
      "tRANSFER-eNCODING",
    ],
  ];
  check(&names, [true, true], [false, false]);
}

// Among them names that begin, end or hold one of the names above and are none
// of them.
#[test]
fn every_other_name_goes_along() {
  let names = [
    ["accept", "Accept", "ACCEPT"],
    ["user-agent", "User-Agent", "USER-AGENT"],
    ["accept-encoding", "Accept-Encoding", "ACCEPT-ENCODING"],
    ["if-none-match", "If-None-Match", "IF-NONE-MATCH"],
    ["x-api-key", "X-Api-Key", "X-API-KEY"],
    ["set-cookie", "Set-Cookie", "SET-COOKIE"],
    ["cookie2", "Cookie2", "COOKIE2"],
    ["authorizatio", "Authorizatio", "AUTHORIZATIO"],
    ["authorizations", "Authorizations", "AUTHORIZATIONS"],
    ["hostname", "Hostname", "HOSTNAME"],
    ["content", "Content", "CONTENT"],
    ["contents", "Contents", "CONTENTS"],
    [
      "x-content-type-options",
      "X-Content-Type-Options",
      "X-CONTENT-TYPE-OPTIONS",
    ],
    ["want-repr-digest", "Want-Repr-Digest", "WANT-REPR-DIGEST"],
    ["te", "TE", "Te"],
    // No field has these.
    ["", " host", "host "],
  ];
  check(&names, [true, true], [true, true]);
}
