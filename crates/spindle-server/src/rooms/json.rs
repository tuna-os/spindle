//! JSON arrays written an element at a time.
//!
//! A large room's state is some megabytes of JSON and, parsed into `Value`s,
//! hundreds. An answer built as one `Value` holds all of them at once, and
//! the allocator keeps what such a peak took: with glibc's, one arena for
//! each of the threads the reads ran on. An answer that only copies events
//! out writes each and lets it go.

use serde::Serialize;

use super::RoomError;

/// A JSON array under construction, and what an answer has in front of it:
/// written in the one buffer, because a copy to put it there is as large as
/// the array.
pub(super) struct Array {
    out: Vec<u8>,
    empty: bool,
}

impl Array {
    pub(super) fn new() -> Self {
        Self::after("")
    }

    /// An array that follows `text`.
    pub(super) fn after(text: &str) -> Self {
        let mut out = text.as_bytes().to_vec();
        out.push(b'[');
        Self { out, empty: true }
    }

    pub(super) fn push(&mut self, element: &impl Serialize) -> Result<(), RoomError> {
        if !std::mem::take(&mut self.empty) {
            self.out.push(b',');
        }
        serde_json::to_writer(&mut self.out, element)?;
        Ok(())
    }

    pub(super) fn finish(self) -> Result<String, RoomError> {
        self.before("")
    }

    /// [`Self::finish`], with `text` behind the array.
    pub(super) fn before(mut self, text: &str) -> Result<String, RoomError> {
        self.out.push(b']');
        self.out.extend_from_slice(text.as_bytes());
        String::from_utf8(self.out).map_err(|error| RoomError::Build(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::Array;

    #[test]
    fn the_bytes_are_those_of_the_whole_array() {
        let elements = [
            json!({ "b": [1, "\u{e9}\n"], "a": null }),
            json!(2),
            json!("x"),
        ];
        for count in 0..=elements.len() {
            let mut array = Array::new();
            for element in &elements[..count] {
                array.push(element).unwrap();
            }
            let whole = Value::Array(elements[..count].to_vec()).to_string();
            assert_eq!(array.finish().unwrap(), whole);
        }
    }

    #[test]
    fn what_surrounds_an_array_is_no_element_of_it() {
        let mut array = Array::after(r#"{"a":"#);
        array.push(&1).unwrap();
        array.push(&2).unwrap();
        assert_eq!(array.before("}").unwrap(), r#"{"a":[1,2]}"#);
        let none = Array::after(r#"{"a":"#).before("}").unwrap();
        assert_eq!(none, r#"{"a":[]}"#);
    }
}
