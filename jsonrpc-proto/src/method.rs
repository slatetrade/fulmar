/// A JSON-RPC method, typed: its name, its parameters and its result.
///
/// An implementor is usually a unit struct that only names the method.
/// Method names starting with `rpc.` are reserved for system extensions by the
/// JSON-RPC 2.0 specification; this crate documents the convention without
/// enforcing or rejecting `rpc.` prefixes.
pub trait RpcMethod {
  /// The method name sent in the request's `method` member.
  ///
  /// Names starting with `rpc.` are reserved for system extensions by the
  /// JSON-RPC 2.0 specification and are not enforced at runtime.
  const METHOD: &'static str;

  /// Whether sending this call twice is safe.
  ///
  /// It fails closed: the default is `false`, and only a method that is safe
  /// to send twice sets it.
  const IS_IDEMPOTENT: bool = false;

  /// The parameters, serialized into the request's `params` member.
  ///
  /// `()` means the method takes no params.
  type Params: serde::Serialize;

  /// The result, deserialized from the response's `result` member.
  type Output: serde::de::DeserializeOwned;
}
