use opentelemetry_proto::tonic::common::v1::{
    AnyValue, ArrayValue, KeyValue, KeyValueList, any_value,
};
use types::pq::containers::AggregateId;

// JSON integers in the measurement schema stop at 2^53 - 1.
const MAX_INTEGER: u64 = (1 << 53) - 1;

#[derive(Clone)]
pub enum Value {
    String(String),
    Integer(i64),
    Boolean(bool),
    Map(Vec<(&'static str, Self)>),
    Array(Vec<Self>),
}

impl Value {
    pub fn missing(reason: &'static str) -> Self {
        Self::Map(vec![("missing", reason.into())])
    }

    pub fn into_any(self) -> AnyValue {
        let value = match self {
            Self::String(string) => any_value::Value::StringValue(string),
            Self::Integer(integer) => any_value::Value::IntValue(integer),
            Self::Boolean(boolean) => any_value::Value::BoolValue(boolean),
            Self::Map(fields) => any_value::Value::KvlistValue(KeyValueList {
                values: fields
                    .into_iter()
                    .map(|(key, value)| key_value(key.to_owned(), value))
                    .collect(),
            }),
            Self::Array(values) => any_value::Value::ArrayValue(ArrayValue {
                values: values.into_iter().map(Self::into_any).collect(),
            }),
        };

        AnyValue { value: Some(value) }
    }
}

impl From<&str> for Value {
    fn from(string: &str) -> Self {
        Self::String(string.to_owned())
    }
}

impl From<String> for Value {
    fn from(string: String) -> Self {
        Self::String(string)
    }
}

impl From<u64> for Value {
    fn from(integer: u64) -> Self {
        Self::Integer(i64::try_from(integer.min(MAX_INTEGER)).unwrap_or_default())
    }
}

impl From<usize> for Value {
    fn from(integer: usize) -> Self {
        u64::try_from(integer).unwrap_or(u64::MAX).into()
    }
}

impl From<bool> for Value {
    fn from(boolean: bool) -> Self {
        Self::Boolean(boolean)
    }
}

pub fn key_value(key: String, value: Value) -> KeyValue {
    KeyValue {
        key,
        value: Some(value.into_any()),
    }
}

pub fn hex(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// The CL gossip message identity: full topic and message ID.
pub fn message(topic: &str, message_id: &[u8]) -> Value {
    Value::Map(vec![
        ("topic", topic.into()),
        ("gossip_id", hex(message_id).into()),
    ])
}

/// The PQ aggregate message identity on gossipsub.
pub fn waggle_message(topic: &str, aggregate_id: &AggregateId) -> Value {
    Value::Map(vec![
        ("topic", topic.into()),
        ("transport", "waggle".into()),
        ("slot", aggregate_id.slot.into()),
        ("aggregator_index", aggregate_id.aggregator_index.into()),
        ("woof_header_root", hex(aggregate_id.header_root).into()),
    ])
}

pub fn aggregate_message(topic: &str, message_id: &[u8]) -> Value {
    Value::Map(vec![
        ("topic", topic.into()),
        ("transport", "gossipsub".into()),
        ("gossip_message_id", hex(message_id).into()),
    ])
}
