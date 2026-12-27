use serde_json::Value;
use sha2::{Digest, Sha256};

pub(super) fn canonical_json(value: &Value) -> String {
    match value {
        Value::Array(items) => format!(
            "[{}]",
            items
                .iter()
                .map(canonical_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
            let body: Vec<String> = entries
                .into_iter()
                .map(|(k, v)| format!("{}:{}", Value::String(k.clone()), canonical_json(v)))
                .collect();
            format!("{{{}}}", body.join(","))
        }
        scalar => scalar.to_string(),
    }
}

pub(super) fn canonical_value_digest(value: &Value) -> String {
    let mut hasher = Sha256::new();
    hash_canonical(&mut hasher, value);
    let full = hex::encode(hasher.finalize());
    full[..16].to_owned()
}

fn hash_canonical(hasher: &mut Sha256, value: &Value) {
    match value {
        Value::Null => hasher.update(b"N"),
        Value::Bool(b) => hasher.update(if *b { b"T" } else { b"F" }),
        Value::Number(n) => {
            hasher.update(b"#");
            let s = n.to_string();
            hasher.update((s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        Value::String(s) => {
            hasher.update(b"S");
            hasher.update((s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        Value::Array(arr) => {
            hasher.update(b"[");
            hasher.update((arr.len() as u64).to_le_bytes());
            for item in arr {
                hash_canonical(hasher, item);
            }
            hasher.update(b"]");
        }
        Value::Object(map) => {
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            hasher.update(b"{");
            hasher.update((keys.len() as u64).to_le_bytes());
            for k in keys {
                hasher.update((k.len() as u64).to_le_bytes());
                hasher.update(k.as_bytes());
                if let Some(v) = map.get(k) {
                    hash_canonical(hasher, v);
                }
            }
            hasher.update(b"}");
        }
    }
}
