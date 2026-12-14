//! A small JSON reader: objects keep the order of their keys, as Python's dict does (a repeated
//! key keeps its first place and its last value). Integers are i128; anything else numeric is a
//! Float, which no check accepts.

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i128),
    Float,
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(o) => o.iter().find(|e| e.0 == key).map(|e| &e.1),
            _ => None,
        }
    }
    pub fn obj(&self) -> Option<&Vec<(String, Json)>> {
        match self {
            Json::Obj(o) => Some(o),
            _ => None,
        }
    }
    pub fn arr(&self) -> Option<&Vec<Json>> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn int(&self) -> Option<i128> {
        match self {
            Json::Int(i) => Some(*i),
            _ => None,
        }
    }
    pub fn str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    /// Python's truth value.
    pub fn truthy(&self) -> bool {
        match self {
            Json::Null => false,
            Json::Bool(b) => *b,
            Json::Int(i) => *i != 0,
            Json::Float => true,
            Json::Str(s) => !s.is_empty(),
            Json::Arr(a) => !a.is_empty(),
            Json::Obj(o) => !o.is_empty(),
        }
    }
    /// Python's repr, as error messages quote values (%r).
    pub fn repr(&self) -> String {
        match self {
            Json::Null => "None".into(),
            Json::Bool(b) => if *b { "True".into() } else { "False".into() },
            Json::Int(i) => i.to_string(),
            Json::Float => "<float>".into(),
            Json::Str(s) => format!("'{}'", s),
            Json::Arr(a) => format!("[{}]", a.iter().map(|x| x.repr()).collect::<Vec<_>>().join(", ")),
            Json::Obj(o) => format!("{{{}}}", o.iter().map(|(k, v)| format!("'{}': {}", k, v.repr())).collect::<Vec<_>>().join(", ")),
        }
    }
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn err<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("bad JSON at byte {}: {}", self.i, what))
    }
    fn lit(&mut self, word: &str, v: Json) -> Result<Json, String> {
        if self.s[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            self.err("unknown literal")
        }
    }
    fn value(&mut self) -> Result<Json, String> {
        self.ws();
        if self.i >= self.s.len() {
            return self.err("unexpected end");
        }
        self.depth += 1;
        if self.depth > 200 {
            return self.err("nested too deeply");
        }
        let v = match self.s[self.i] {
            b'{' => {
                self.i += 1;
                let mut o: Vec<(String, Json)> = Vec::new();
                // (for an object with many keys: where each is, so that a repeated one is found at once)
                let mut place: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
                self.ws();
                if self.i < self.s.len() && self.s[self.i] == b'}' {
                    self.i += 1;
                } else {
                    loop {
                        self.ws();
                        if self.i >= self.s.len() || self.s[self.i] != b'"' {
                            return self.err("expected a key");
                        }
                        let k = self.string()?;
                        self.ws();
                        if self.i >= self.s.len() || self.s[self.i] != b':' {
                            return self.err("expected ':'");
                        }
                        self.i += 1;
                        let v = self.value()?;
                        let at = if o.len() < 16 { o.iter().position(|e| e.0 == k) } else { place.get(&k).copied() };
                        if let Some(at) = at {
                            o[at].1 = v;
                        } else {
                            if o.len() == 15 {
                                place = o.iter().enumerate().map(|(i, e)| (e.0.clone(), i)).collect();
                            }
                            if o.len() >= 15 {
                                place.insert(k.clone(), o.len());
                            }
                            o.push((k, v));
                        }
                        self.ws();
                        match self.s.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b'}') => {
                                self.i += 1;
                                break;
                            }
                            _ => return self.err("expected ',' or '}'"),
                        }
                    }
                }
                Json::Obj(o)
            }
            b'[' => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.i < self.s.len() && self.s[self.i] == b']' {
                    self.i += 1;
                } else {
                    loop {
                        a.push(self.value()?);
                        self.ws();
                        match self.s.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b']') => {
                                self.i += 1;
                                break;
                            }
                            _ => return self.err("expected ',' or ']'"),
                        }
                    }
                }
                Json::Arr(a)
            }
            b'"' => Json::Str(self.string()?),
            b't' => self.lit("true", Json::Bool(true))?,
            b'f' => self.lit("false", Json::Bool(false))?,
            b'n' => self.lit("null", Json::Null)?,
            b'N' => self.lit("NaN", Json::Float)?,
            b'I' => self.lit("Infinity", Json::Float)?,
            b'-' | b'0'..=b'9' => {
                let start = self.i;
                if self.s[self.i] == b'-' {
                    self.i += 1;
                    if self.s[self.i..].starts_with(b"Infinity") {
                        self.i += 8;
                        self.depth -= 1;
                        return Ok(Json::Float);
                    }
                }
                let d0 = self.i;
                while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                    self.i += 1;
                }
                if self.i == d0 || (self.s[d0] == b'0' && self.i - d0 > 1) {
                    return self.err("bad number");
                }
                let mut float = false;
                if self.i < self.s.len() && self.s[self.i] == b'.' {
                    float = true;
                    self.i += 1;
                    let f0 = self.i;
                    while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                        self.i += 1;
                    }
                    if self.i == f0 {
                        return self.err("bad number");
                    }
                }
                if self.i < self.s.len() && (self.s[self.i] == b'e' || self.s[self.i] == b'E') {
                    float = true;
                    self.i += 1;
                    if self.i < self.s.len() && (self.s[self.i] == b'+' || self.s[self.i] == b'-') {
                        self.i += 1;
                    }
                    let e0 = self.i;
                    while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                        self.i += 1;
                    }
                    if self.i == e0 {
                        return self.err("bad number");
                    }
                }
                if float {
                    Json::Float
                } else {
                    match std::str::from_utf8(&self.s[start..self.i]).unwrap().parse::<i128>() {
                        Ok(v) => Json::Int(v),
                        Err(_) => Json::Float, // (too large for 128 bits: no check accepts it)
                    }
                }
            }
            _ => return self.err("unexpected character"),
        };
        self.depth -= 1;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, String> {
        self.i += 1; // the opening quote
        let mut out: Vec<u8> = Vec::new();
        loop {
            let Some(&b) = self.s.get(self.i) else { return self.err("unterminated string") };
            self.i += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let Some(&e) = self.s.get(self.i) else { return self.err("unterminated string") };
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let h = self.s.get(self.i..self.i + 4).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u32::from_str_radix(h, 16).ok());
                            let Some(cp) = h else { return self.err("bad \\u escape") };
                            self.i += 4;
                            // (surrogates: no name in a certificate has one; they become U+FFFD)
                            let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return self.err("bad escape"),
                    }
                }
                0..=0x1F => return self.err("control character in a string"),
                _ => out.push(b),
            }
        }
        String::from_utf8(out).map_err(|_| "bad UTF-8 in a string".to_string())
    }
}

pub fn parse(text: &str) -> Result<Json, String> {
    let mut p = P { s: text.as_bytes(), i: 0, depth: 0 };
    let v = p.value()?;
    p.ws();
    if p.i != p.s.len() {
        return p.err("text after the value");
    }
    Ok(v)
}
