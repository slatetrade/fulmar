/// A JSON-RPC method, typed: its name, its parameters and its result.
///
/// An implementor is usually a unit struct that only names the method.
pub trait RpcMethod {
  /// The method name sent in the request's `method` member.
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
