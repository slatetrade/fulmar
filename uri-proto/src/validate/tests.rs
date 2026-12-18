use super::*;
use crate::debug_probe::assert_withholds_all;

#[test]
fn validators_spot_checks_and_error_redaction() {
  assert!(origin_form("/chat?x=1").is_ok());
  assert!(origin_form("/?").is_ok());
  assert!(origin_form("//x").is_ok());
  assert_eq!(
    origin_form("/MARKER ").unwrap_err(),
    UriError::new(UriErrorKind::Path, 7)
  );
  let err = origin_form("/MARKER ").unwrap_err();
  assert_withholds_all(&err, b"/MARKER ", &["MARKER"]);

  assert!(query("a?b/c").is_ok());
  assert!(query("").is_ok());
  assert_eq!(
    query("a#").unwrap_err(),
    UriError::new(UriErrorKind::Query, 1)
  );

  assert!(host_port("example.com:443").is_ok());
  assert!(host_port("[::1]:8080").is_ok());
  assert!(host_port("[v1.a]").is_ok());
  assert!(host_port("h:").is_ok());
  assert_eq!(
    host_port("").unwrap_err(),
    UriError::new(UriErrorKind::Host, 0)
  );
  assert_eq!(
    host_port(":80").unwrap_err(),
    UriError::new(UriErrorKind::Host, 0)
  );
  assert_eq!(
    host_port(":8a").unwrap_err(),
    UriError::new(UriErrorKind::Host, 0)
  );
  assert_eq!(
    host_port(":%zz").unwrap_err(),
    UriError::new(UriErrorKind::Host, 0)
  );
  assert_eq!(
    host_port("h:%zz").unwrap_err(),
    UriError::new(UriErrorKind::Port, 2)
  );
  assert_eq!(
    host_port("h:%4").unwrap_err(),
    UriError::new(UriErrorKind::Port, 2)
  );
  assert_eq!(
    host_port("h:%").unwrap_err(),
    UriError::new(UriErrorKind::Port, 2)
  );
}
