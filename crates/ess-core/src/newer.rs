//! What a newer version of the app stored in the vault that this one has no field for. Loading ignores it, so saving
//! would erase it: it is kept as it was read and put back into whatever it belonged to when the vault is written.
//!
//! Only a file that has such fields takes this path. (The values pass through [`serde_json::Value`] then, which is not
//! wiped from memory like the fields this version knows.)

use serde_json::Value;

pub(crate) struct Newer {
    /// The body as it was read, and as this version writes what it read: the difference is what it does not know.
    read: Value,
    known: Value,
}

impl Newer {
    /// `None` when this version knows everything in the body.
    pub(crate) fn find(read: Value, known: Value) -> Option<Self> {
        has_unknown(&read, &known).then_some(Self { read, known })
    }

    /// Put the unknown fields back into `now`, the data about to be written. Something removed since stays removed.
    pub(crate) fn restore(&self, now: &mut Value) {
        graft(now, &self.read, &self.known);
    }
}

fn has_unknown(read: &Value, known: &Value) -> bool {
    match (read, known) {
        (Value::Object(r), Value::Object(k)) => r.iter().any(|(name, v)| match k.get(name) {
            Some(kv) => has_unknown(v, kv),
            None => !v.is_null(),
        }),
        (Value::Array(r), Value::Array(k)) => r.iter().zip(k).any(|(a, b)| has_unknown(a, b)),
        _ => false,
    }
}

fn graft(now: &mut Value, read: &Value, known: &Value) {
    match (now, read, known) {
        (Value::Object(n), Value::Object(r), Value::Object(k)) => {
            for (name, v) in r {
                match k.get(name) {
                    Some(kv) => {
                        if let Some(nv) = n.get_mut(name) {
                            graft(nv, v, kv);
                        }
                    }
                    None => {
                        n.entry(name.clone()).or_insert_with(|| v.clone());
                    }
                }
            }
        }
        (Value::Array(n), Value::Array(r), Value::Array(k)) => {
            for item in n {
                if let Some(i) = same_item(item, k) {
                    if let Some(rv) = r.get(i) {
                        graft(item, rv, &k[i]);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Which of the items read `item` is: the only one with its id, or else one that is identical (history lines and chat
/// messages have no id and are never edited).
fn same_item(item: &Value, read: &[Value]) -> Option<usize> {
    if let Some(id) = item.get("id").and_then(Value::as_str) {
        let mut found = read.iter().enumerate().filter(|(_, v)| v.get("id").and_then(Value::as_str) == Some(id));
        if let (Some((i, _)), None) = (found.next(), found.next()) {
            return Some(i);
        }
    }
    read.iter().position(|v| v == item)
}
