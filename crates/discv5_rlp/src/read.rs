// Decoding.

/// Why some bytes aren't the RLP encoding of what was expected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RlpError {
    /// The input ends before the value does.
    TooShort,
    /// A shorter encoding of the same value exists.
    NotCanonical,
    /// A list in place of bytes, or bytes in place of a list.
    WrongKind,
    /// A number or a fixed-size value of the wrong length.
    WrongLength,
    /// Something follows the last expected value.
    TrailingBytes,
}

/// The elements of a list that haven't been read yet.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

/// One value: whether it is a list, what it holds, and all of its bytes.
struct Value<'a> {
    is_list: bool,
    payload: &'a [u8],
    whole: &'a [u8],
}

/// The length in a long header, whose digits are `digits`.
fn long_length(digits: &[u8]) -> Result<usize, RlpError> {
    if digits.first() == Some(&0) {
        return Err(RlpError::NotCanonical);
    }
    let mut length = 0u64;
    for digit in digits {
        length = length << 8 | *digit as u64;
    }
    if length < 56 {
        return Err(RlpError::NotCanonical);
    }
    Ok(length as usize)
}

impl<'a> Reader<'a> {
    /// Reads `bytes` as the payload of a list.
    pub fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { rest: bytes }
    }

    /// Reads `bytes`, which must be one whole list.
    pub fn of_list(bytes: &'a [u8]) -> Result<Reader<'a>, RlpError> {
        let mut outer = Reader { rest: bytes };
        let inner = outer.list()?;
        outer.finish()?;
        Ok(inner)
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Checks that nothing is left.
    pub fn finish(&self) -> Result<(), RlpError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(RlpError::TrailingBytes)
        }
    }

    /// The bytes that haven't been read yet.
    pub fn rest(&self) -> &'a [u8] {
        self.rest
    }

    fn value(&mut self) -> Result<Value<'a>, RlpError> {
        let rest = self.rest;
        let Some(first) = rest.first() else {
            return Err(RlpError::TooShort);
        };
        let first = *first;
        let is_list = first >= 0xc0;
        let short = (first & 0x3f) as usize;
        let (start, length) = if first < 0x80 {
            (0, 1)
        } else if short < 56 {
            (1, short)
        } else {
            let start = short.saturating_sub(54);
            match rest.get(1..start) {
                Some(digits) => (start, long_length(digits)?),
                None => return Err(RlpError::TooShort),
            }
        };
        let end = start.saturating_add(length);
        let (Some(payload), Some(whole), Some(after)) =
            (rest.get(start..end), rest.get(..end), rest.get(end..))
        else {
            return Err(RlpError::TooShort);
        };
        if start == 1 && !is_list && length == 1 && payload.first() < Some(&0x80) {
            return Err(RlpError::NotCanonical);
        }
        self.rest = after;
        Ok(Value {
            is_list,
            payload,
            whole,
        })
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], RlpError> {
        let value = self.value()?;
        if value.is_list {
            return Err(RlpError::WrongKind);
        }
        Ok(value.payload)
    }

    pub fn list(&mut self) -> Result<Reader<'a>, RlpError> {
        let value = self.value()?;
        if !value.is_list {
            return Err(RlpError::WrongKind);
        }
        Ok(Reader {
            rest: value.payload,
        })
    }

    /// The whole encoding of the next value, with its header.
    pub fn raw(&mut self) -> Result<&'a [u8], RlpError> {
        Ok(self.value()?.whole)
    }

    pub fn u64(&mut self) -> Result<u64, RlpError> {
        let bytes = self.bytes()?;
        if bytes.len() > 8 {
            return Err(RlpError::WrongLength);
        }
        if bytes.first() == Some(&0) {
            return Err(RlpError::NotCanonical);
        }
        let mut value = 0u64;
        for byte in bytes {
            value = value << 8 | *byte as u64;
        }
        Ok(value)
    }

    pub fn u16(&mut self) -> Result<u16, RlpError> {
        let value = self.u64()?;
        if value > 0xffff {
            return Err(RlpError::WrongLength);
        }
        Ok(value as u16)
    }
}
