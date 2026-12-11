use core::fmt;

use jsonrpc_proto::{Category, CodecError, DecodeError, JsonCodec, SerdeJson};
use serde::de::{
  DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor,
};
use serde::ser::{
  Serialize, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
  SerializeTupleStruct, SerializeTupleVariant, Serializer,
};

const RAW_VALUE_TOKEN: &str = "$serde_json::private::RawValue";

/// A test-only [`JsonCodec`] that refuses `serde_json`'s private `RawValue`
/// token in both directions.
#[derive(Clone, Copy, Debug, Default)]
pub struct RefusingSerdeJson;

impl JsonCodec for RefusingSerdeJson {
  fn encode<T: Serialize + ?Sized>(value: &T, out: &mut Vec<u8>) -> Result<(), CodecError> {
    value
      .serialize(TokenChecker)
      .map_err(|_| CodecError::new(Category::Data, 0, 0))?;
    SerdeJson::encode(value, out)
  }

  fn decode<'a, T: serde::Deserialize<'a>>(json: &'a str) -> Result<T, DecodeError> {
    let mut de = serde_json::Deserializer::from_str(json);
    let value = T::deserialize(RefusingDeserializer(&mut de)).map_err(decode_error_from_serde)?;
    de.end().map_err(decode_error_from_serde)?;
    Ok(value)
  }
}

fn decode_error_from_serde(err: serde_json::Error) -> DecodeError {
  let category = match err.classify() {
    serde_json::error::Category::Syntax => Category::Syntax,
    serde_json::error::Category::Data | serde_json::error::Category::Io => Category::Data,
    serde_json::error::Category::Eof => Category::Eof,
  };
  DecodeError::new(category, err.line(), err.column())
}

#[derive(Debug)]
struct CheckError;

impl fmt::Display for CheckError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("serde_json raw value token is refused")
  }
}

impl std::error::Error for CheckError {}

impl serde::ser::Error for CheckError {
  fn custom<T: fmt::Display>(_msg: T) -> Self {
    Self
  }
}

#[derive(Clone, Copy)]
struct TokenChecker;

struct TokenCompound;

impl Serializer for TokenChecker {
  type Ok = ();
  type Error = CheckError;
  type SerializeSeq = TokenCompound;
  type SerializeTuple = TokenCompound;
  type SerializeTupleStruct = TokenCompound;
  type SerializeTupleVariant = TokenCompound;
  type SerializeMap = TokenCompound;
  type SerializeStruct = TokenCompound;
  type SerializeStructVariant = TokenCompound;

  fn serialize_bool(self, _v: bool) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_i8(self, _v: i8) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_i16(self, _v: i16) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_i32(self, _v: i32) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_i64(self, _v: i64) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_i128(self, _v: i128) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_u8(self, _v: u8) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_u16(self, _v: u16) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_u32(self, _v: u32) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_u64(self, _v: u64) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_u128(self, _v: u128) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_f32(self, _v: f32) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_f64(self, _v: f64) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_char(self, _v: char) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_str(self, _v: &str) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_bytes(self, _v: &[u8]) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_none(self) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), CheckError> {
    value.serialize(self)
  }

  fn serialize_unit(self) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_unit_struct(self, _name: &'static str) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_unit_variant(
    self,
    _name: &'static str,
    _variant_index: u32,
    _variant: &'static str,
  ) -> Result<(), CheckError> {
    Ok(())
  }

  fn serialize_newtype_struct<T: ?Sized + Serialize>(
    self,
    name: &'static str,
    value: &T,
  ) -> Result<(), CheckError> {
    if name == RAW_VALUE_TOKEN {
      return Err(CheckError);
    }
    value.serialize(self)
  }

  fn serialize_newtype_variant<T: ?Sized + Serialize>(
    self,
    _name: &'static str,
    _variant_index: u32,
    _variant: &'static str,
    value: &T,
  ) -> Result<(), CheckError> {
    value.serialize(self)
  }

  fn serialize_seq(self, _len: Option<usize>) -> Result<TokenCompound, CheckError> {
    Ok(TokenCompound)
  }

  fn serialize_tuple(self, _len: usize) -> Result<TokenCompound, CheckError> {
    Ok(TokenCompound)
  }

  fn serialize_tuple_struct(
    self,
    _name: &'static str,
    _len: usize,
  ) -> Result<TokenCompound, CheckError> {
    Ok(TokenCompound)
  }

  fn serialize_tuple_variant(
    self,
    _name: &'static str,
    _variant_index: u32,
    _variant: &'static str,
    _len: usize,
  ) -> Result<TokenCompound, CheckError> {
    Ok(TokenCompound)
  }

  fn serialize_map(self, _len: Option<usize>) -> Result<TokenCompound, CheckError> {
    Ok(TokenCompound)
  }

  fn serialize_struct(self, name: &'static str, _len: usize) -> Result<TokenCompound, CheckError> {
    if name == RAW_VALUE_TOKEN {
      return Err(CheckError);
    }
    Ok(TokenCompound)
  }

  fn serialize_struct_variant(
    self,
    _name: &'static str,
    _variant_index: u32,
    _variant: &'static str,
    _len: usize,
  ) -> Result<TokenCompound, CheckError> {
    Ok(TokenCompound)
  }

  fn collect_str<T: ?Sized + fmt::Display>(self, _value: &T) -> Result<(), CheckError> {
    Ok(())
  }
}

impl SerializeSeq for TokenCompound {
  type Ok = ();
  type Error = CheckError;

  fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CheckError> {
    value.serialize(TokenChecker)
  }

  fn end(self) -> Result<(), CheckError> {
    Ok(())
  }
}

impl SerializeTuple for TokenCompound {
  type Ok = ();
  type Error = CheckError;

  fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CheckError> {
    value.serialize(TokenChecker)
  }

  fn end(self) -> Result<(), CheckError> {
    Ok(())
  }
}

impl SerializeTupleStruct for TokenCompound {
  type Ok = ();
  type Error = CheckError;

  fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CheckError> {
    value.serialize(TokenChecker)
  }

  fn end(self) -> Result<(), CheckError> {
    Ok(())
  }
}

impl SerializeTupleVariant for TokenCompound {
  type Ok = ();
  type Error = CheckError;

  fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CheckError> {
    value.serialize(TokenChecker)
  }

  fn end(self) -> Result<(), CheckError> {
    Ok(())
  }
}

impl SerializeMap for TokenCompound {
  type Ok = ();
  type Error = CheckError;

  fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), CheckError> {
    key.serialize(TokenChecker)
  }

  fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), CheckError> {
    value.serialize(TokenChecker)
  }

  fn end(self) -> Result<(), CheckError> {
    Ok(())
  }
}

impl SerializeStruct for TokenCompound {
  type Ok = ();
  type Error = CheckError;

  fn serialize_field<T: ?Sized + Serialize>(
    &mut self,
    _key: &'static str,
    value: &T,
  ) -> Result<(), CheckError> {
    value.serialize(TokenChecker)
  }

  fn end(self) -> Result<(), CheckError> {
    Ok(())
  }
}

impl SerializeStructVariant for TokenCompound {
  type Ok = ();
  type Error = CheckError;

  fn serialize_field<T: ?Sized + Serialize>(
    &mut self,
    _key: &'static str,
    value: &T,
  ) -> Result<(), CheckError> {
    value.serialize(TokenChecker)
  }

  fn end(self) -> Result<(), CheckError> {
    Ok(())
  }
}

struct RefusingDeserializer<D>(D);
struct RefusingVisitor<V>(V);
struct RefusingSeed<S>(S);
struct RefusingSeq<A>(A);
struct RefusingMap<A>(A);
struct RefusingEnum<A>(A);
struct RefusingVariant<A>(A);

impl<'de, D> Deserializer<'de> for RefusingDeserializer<D>
where
  D: Deserializer<'de>,
{
  type Error = D::Error;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_any(RefusingVisitor(visitor))
  }

  fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_bool(RefusingVisitor(visitor))
  }

  fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_i8(RefusingVisitor(visitor))
  }

  fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_i16(RefusingVisitor(visitor))
  }

  fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_i32(RefusingVisitor(visitor))
  }

  fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_i64(RefusingVisitor(visitor))
  }

  fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_i128(RefusingVisitor(visitor))
  }

  fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_u8(RefusingVisitor(visitor))
  }

  fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_u16(RefusingVisitor(visitor))
  }

  fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_u32(RefusingVisitor(visitor))
  }

  fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_u64(RefusingVisitor(visitor))
  }

  fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_u128(RefusingVisitor(visitor))
  }

  fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_f32(RefusingVisitor(visitor))
  }

  fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_f64(RefusingVisitor(visitor))
  }

  fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_char(RefusingVisitor(visitor))
  }

  fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_str(RefusingVisitor(visitor))
  }

  fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_string(RefusingVisitor(visitor))
  }

  fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_bytes(RefusingVisitor(visitor))
  }

  fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_byte_buf(RefusingVisitor(visitor))
  }

  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_option(RefusingVisitor(visitor))
  }

  fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_unit(RefusingVisitor(visitor))
  }

  fn deserialize_unit_struct<V: Visitor<'de>>(
    self,
    name: &'static str,
    visitor: V,
  ) -> Result<V::Value, Self::Error> {
    self
      .0
      .deserialize_unit_struct(name, RefusingVisitor(visitor))
  }

  fn deserialize_newtype_struct<V: Visitor<'de>>(
    self,
    name: &'static str,
    visitor: V,
  ) -> Result<V::Value, Self::Error> {
    if name == RAW_VALUE_TOKEN {
      return Err(serde::de::Error::custom(
        "serde_json raw value token is refused",
      ));
    }
    self
      .0
      .deserialize_newtype_struct(name, RefusingVisitor(visitor))
  }

  fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_seq(RefusingVisitor(visitor))
  }

  fn deserialize_tuple<V: Visitor<'de>>(
    self,
    len: usize,
    visitor: V,
  ) -> Result<V::Value, Self::Error> {
    self.0.deserialize_tuple(len, RefusingVisitor(visitor))
  }

  fn deserialize_tuple_struct<V: Visitor<'de>>(
    self,
    name: &'static str,
    len: usize,
    visitor: V,
  ) -> Result<V::Value, Self::Error> {
    self
      .0
      .deserialize_tuple_struct(name, len, RefusingVisitor(visitor))
  }

  fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_map(RefusingVisitor(visitor))
  }

  fn deserialize_struct<V: Visitor<'de>>(
    self,
    name: &'static str,
    fields: &'static [&'static str],
    visitor: V,
  ) -> Result<V::Value, Self::Error> {
    self
      .0
      .deserialize_struct(name, fields, RefusingVisitor(visitor))
  }

  fn deserialize_enum<V: Visitor<'de>>(
    self,
    name: &'static str,
    variants: &'static [&'static str],
    visitor: V,
  ) -> Result<V::Value, Self::Error> {
    self
      .0
      .deserialize_enum(name, variants, RefusingVisitor(visitor))
  }

  fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_identifier(RefusingVisitor(visitor))
  }

  fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.deserialize_ignored_any(RefusingVisitor(visitor))
  }

  fn is_human_readable(&self) -> bool {
    self.0.is_human_readable()
  }
}

impl<'de, V> Visitor<'de> for RefusingVisitor<V>
where
  V: Visitor<'de>,
{
  type Value = V::Value;

  fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.0.expecting(formatter)
  }

  fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
    self.0.visit_bool(v)
  }

  fn visit_i8<E: serde::de::Error>(self, v: i8) -> Result<Self::Value, E> {
    self.0.visit_i8(v)
  }

  fn visit_i16<E: serde::de::Error>(self, v: i16) -> Result<Self::Value, E> {
    self.0.visit_i16(v)
  }

  fn visit_i32<E: serde::de::Error>(self, v: i32) -> Result<Self::Value, E> {
    self.0.visit_i32(v)
  }

  fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
    self.0.visit_i64(v)
  }

  fn visit_i128<E: serde::de::Error>(self, v: i128) -> Result<Self::Value, E> {
    self.0.visit_i128(v)
  }

  fn visit_u8<E: serde::de::Error>(self, v: u8) -> Result<Self::Value, E> {
    self.0.visit_u8(v)
  }

  fn visit_u16<E: serde::de::Error>(self, v: u16) -> Result<Self::Value, E> {
    self.0.visit_u16(v)
  }

  fn visit_u32<E: serde::de::Error>(self, v: u32) -> Result<Self::Value, E> {
    self.0.visit_u32(v)
  }

  fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
    self.0.visit_u64(v)
  }

  fn visit_u128<E: serde::de::Error>(self, v: u128) -> Result<Self::Value, E> {
    self.0.visit_u128(v)
  }

  fn visit_f32<E: serde::de::Error>(self, v: f32) -> Result<Self::Value, E> {
    self.0.visit_f32(v)
  }

  fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
    self.0.visit_f64(v)
  }

  fn visit_char<E: serde::de::Error>(self, v: char) -> Result<Self::Value, E> {
    self.0.visit_char(v)
  }

  fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
    self.0.visit_str(v)
  }

  fn visit_borrowed_str<E: serde::de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
    self.0.visit_borrowed_str(v)
  }

  fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
    self.0.visit_string(v)
  }

  fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
    self.0.visit_bytes(v)
  }

  fn visit_borrowed_bytes<E: serde::de::Error>(self, v: &'de [u8]) -> Result<Self::Value, E> {
    self.0.visit_borrowed_bytes(v)
  }

  fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
    self.0.visit_byte_buf(v)
  }

  fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
    self.0.visit_none()
  }

  fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    self.0.visit_some(RefusingDeserializer(deserializer))
  }

  fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
    self.0.visit_unit()
  }

  fn visit_newtype_struct<D: Deserializer<'de>>(
    self,
    deserializer: D,
  ) -> Result<Self::Value, D::Error> {
    self
      .0
      .visit_newtype_struct(RefusingDeserializer(deserializer))
  }

  fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
    self.0.visit_seq(RefusingSeq(seq))
  }

  fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
    self.0.visit_map(RefusingMap(map))
  }

  fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
    self.0.visit_enum(RefusingEnum(data))
  }
}

impl<'de, S> DeserializeSeed<'de> for RefusingSeed<S>
where
  S: DeserializeSeed<'de>,
{
  type Value = S::Value;

  fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    self.0.deserialize(RefusingDeserializer(deserializer))
  }
}

impl<'de, A> SeqAccess<'de> for RefusingSeq<A>
where
  A: SeqAccess<'de>,
{
  type Error = A::Error;

  fn next_element_seed<T: DeserializeSeed<'de>>(
    &mut self,
    seed: T,
  ) -> Result<Option<T::Value>, Self::Error> {
    self.0.next_element_seed(RefusingSeed(seed))
  }

  fn size_hint(&self) -> Option<usize> {
    self.0.size_hint()
  }
}

impl<'de, A> MapAccess<'de> for RefusingMap<A>
where
  A: MapAccess<'de>,
{
  type Error = A::Error;

  fn next_key_seed<K: DeserializeSeed<'de>>(
    &mut self,
    seed: K,
  ) -> Result<Option<K::Value>, Self::Error> {
    self.0.next_key_seed(RefusingSeed(seed))
  }

  fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    self.0.next_value_seed(RefusingSeed(seed))
  }

  fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(
    &mut self,
    kseed: K,
    vseed: V,
  ) -> Result<Option<(K::Value, V::Value)>, Self::Error> {
    self
      .0
      .next_entry_seed(RefusingSeed(kseed), RefusingSeed(vseed))
  }

  fn size_hint(&self) -> Option<usize> {
    self.0.size_hint()
  }
}

impl<'de, A> EnumAccess<'de> for RefusingEnum<A>
where
  A: EnumAccess<'de>,
{
  type Error = A::Error;
  type Variant = RefusingVariant<A::Variant>;

  fn variant_seed<V: DeserializeSeed<'de>>(
    self,
    seed: V,
  ) -> Result<(V::Value, Self::Variant), Self::Error> {
    let (value, variant) = self.0.variant_seed(RefusingSeed(seed))?;
    Ok((value, RefusingVariant(variant)))
  }
}

impl<'de, A> VariantAccess<'de> for RefusingVariant<A>
where
  A: VariantAccess<'de>,
{
  type Error = A::Error;

  fn unit_variant(self) -> Result<(), Self::Error> {
    self.0.unit_variant()
  }

  fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Self::Error> {
    self.0.newtype_variant_seed(RefusingSeed(seed))
  }

  fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    self.0.tuple_variant(len, RefusingVisitor(visitor))
  }

  fn struct_variant<V: Visitor<'de>>(
    self,
    fields: &'static [&'static str],
    visitor: V,
  ) -> Result<V::Value, Self::Error> {
    self.0.struct_variant(fields, RefusingVisitor(visitor))
  }
}
