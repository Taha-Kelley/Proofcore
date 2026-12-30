//! Deterministic CBOR (RFC 8949 §4.2) restricted to uint, bytes, text, array.
//! The decoder rejects every non-canonical encoding.
use crate::error::{bad, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    U(u64),
    B(Vec<u8>),
    T(String),
    A(Vec<Value>),
}

const MAX_DEPTH: usize = 16;
const MAX_ITEMS: usize = 5_000_000;

pub fn bytes(b: &[u8]) -> Value {
    Value::B(b.to_vec())
}
pub fn text(s: &str) -> Value {
    Value::T(s.to_owned())
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.extend([m | 24, n as u8]);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend((n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend((n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend(n.to_be_bytes());
    }
}

fn write(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::U(n) => head(out, 0, *n),
        Value::B(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::T(s) => {
            head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::A(a) => {
            head(out, 4, a.len() as u64);
            a.iter().for_each(|x| write(x, out));
        }
    }
}

pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write(v, &mut out);
    out
}

struct Dec<'a> {
    b: &'a [u8],
    items: usize,
}

impl<'a> Dec<'a> {
    fn take(&mut self, n: u64) -> Result<&'a [u8]> {
        if n > self.b.len() as u64 {
            return Err(bad("truncated"));
        }
        let (a, rest) = self.b.split_at(n as usize);
        self.b = rest;
        Ok(a)
    }

    fn value(&mut self, depth: usize) -> Result<Value> {
        self.items += 1;
        if depth > MAX_DEPTH || self.items > MAX_ITEMS {
            return Err(bad("structure too large"));
        }
        let first = self.take(1)?[0];
        let (major, info) = (first >> 5, first & 31);
        let n = match info {
            0..=23 => info as u64,
            24..=27 => {
                let len = 1u64 << (info - 24);
                let n = self.take(len)?.iter().fold(0u64, |a, &x| (a << 8) | x as u64);
                let min = [24u64, 0x100, 0x1_0000, 0x1_0000_0000][(info - 24) as usize];
                if n < min {
                    return Err(bad("non-canonical integer"));
                }
                n
            }
            _ => return Err(bad("indefinite or reserved length")),
        };
        Ok(match major {
            0 => Value::U(n),
            2 => Value::B(self.take(n)?.to_vec()),
            3 => Value::T(String::from_utf8(self.take(n)?.to_vec()).map_err(|_| bad("utf-8"))?),
            4 => {
                if n > self.b.len() as u64 {
                    return Err(bad("truncated array"));
                }
                let mut a = Vec::new();
                for _ in 0..n {
                    a.push(self.value(depth + 1)?);
                }
                Value::A(a)
            }
            _ => return Err(bad("unsupported type")),
        })
    }
}

pub fn decode(b: &[u8]) -> Result<Value> {
    let mut d = Dec { b, items: 0 };
    let v = d.value(0)?;
    if !d.b.is_empty() {
        return Err(bad("trailing bytes"));
    }
    Ok(v)
}

impl Value {
    pub fn u(&self) -> Result<u64> {
        match self {
            Value::U(n) => Ok(*n),
            _ => Err(bad("expected integer")),
        }
    }
    pub fn b(&self) -> Result<&[u8]> {
        match self {
            Value::B(b) => Ok(b),
            _ => Err(bad("expected bytes")),
        }
    }
    pub fn t(&self) -> Result<&str> {
        match self {
            Value::T(s) => Ok(s),
            _ => Err(bad("expected text")),
        }
    }
    pub fn a(&self) -> Result<&[Value]> {
        match self {
            Value::A(a) => Ok(a),
            _ => Err(bad("expected array")),
        }
    }
    /// Array with exactly `n` elements.
    pub fn fields(&self, n: usize) -> Result<&[Value]> {
        let a = self.a()?;
        if a.len() != n {
            return Err(bad("wrong field count"));
        }
        Ok(a)
    }
    pub fn arr<const N: usize>(&self) -> Result<[u8; N]> {
        self.b()?.try_into().map_err(|_| bad("wrong byte length"))
    }
}
