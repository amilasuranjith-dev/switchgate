use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_LINE_BYTES: usize = 256 * 1024;
const MAX_DATA_BYTES: usize = 512 * 1024;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub cache_read_input_tokens: u64,
}

impl TokenUsage {
    pub fn effective_tokens(&self, cache_read_weight: f64) -> u64 {
        let weighted_read =
            ((self.cache_read_input_tokens as f64) * cache_read_weight).round() as u64;
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_creation_input_tokens)
            .saturating_add(weighted_read)
    }

    pub fn is_zero(&self) -> bool {
        self.input_tokens == 0
            && self.output_tokens == 0
            && self.cache_creation_input_tokens == 0
            && self.cache_read_input_tokens == 0
    }
}

/// Zero-copy-friendly SSE stream observer.
/// Splits raw TCP chunks on `\n` (UTF-8 safe), handles `\r\n`, multi-line `data:` blocks,
/// caps line buffers, and overwrites cumulative `message_delta` usage fields.
pub struct SseObserver {
    line_buf: Vec<u8>,
    line_overflowed: bool,
    current_event: String,
    data_buf: String,
    data_overflowed: bool,
    pub usage: TokenUsage,
    pub model: Option<String>,
    pub stream_error: Option<String>,
}

impl Default for SseObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl SseObserver {
    pub fn new() -> Self {
        Self {
            line_buf: Vec::with_capacity(1024),
            line_overflowed: false,
            current_event: String::new(),
            data_buf: String::new(),
            data_overflowed: false,
            usage: TokenUsage::default(),
            model: None,
            stream_error: None,
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        for &b in chunk {
            if b == b'\n' {
                if !self.line_overflowed {
                    // Strip optional trailing '\r'
                    if self.line_buf.last() == Some(&b'\r') {
                        self.line_buf.pop();
                    }
                    let line = String::from_utf8_lossy(&self.line_buf).into_owned();
                    self.process_line(&line);
                }
                self.line_buf.clear();
                self.line_overflowed = false;
            } else if !self.line_overflowed {
                if self.line_buf.len() >= MAX_LINE_BYTES {
                    self.line_buf.clear();
                    self.line_overflowed = true;
                } else {
                    self.line_buf.push(b);
                }
            }
        }
    }

    pub fn finish(&mut self) {
        if !self.line_buf.is_empty() && !self.line_overflowed {
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let line = String::from_utf8_lossy(&self.line_buf).into_owned();
            self.process_line(&line);
            self.line_buf.clear();
        }
        self.flush_event();
    }

    fn process_line(&mut self, line: &str) {
        if line.is_empty() {
            self.flush_event();
            return;
        }
        if line.starts_with(':') {
            // SSE comment / keep-alive ping
            return;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            self.current_event = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("data:")
            && !self.data_overflowed
        {
            let piece = rest.strip_prefix(' ').unwrap_or(rest);
            if self.data_buf.len() + piece.len() + 1 > MAX_DATA_BYTES {
                self.data_buf.clear();
                self.data_overflowed = true;
            } else {
                if !self.data_buf.is_empty() {
                    self.data_buf.push('\n');
                }
                self.data_buf.push_str(piece);
            }
        }
    }

    fn flush_event(&mut self) {
        if self.data_buf.is_empty() || self.data_overflowed {
            self.current_event.clear();
            self.data_buf.clear();
            self.data_overflowed = false;
            return;
        }

        if let Ok(val) = serde_json::from_str::<Value>(&self.data_buf) {
            let ev_type = val
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or(self.current_event.as_str());

            match ev_type {
                "message_start" => {
                    if let Some(msg) = val.get("message") {
                        if let Some(m) = msg.get("model").and_then(Value::as_str) {
                            self.model = Some(m.to_string());
                        }
                        if let Some(u) = msg.get("usage") {
                            apply_usage_overwrite(&mut self.usage, u);
                        }
                    }
                }
                "message_delta" => {
                    // Anthropic message_delta usage is cumulative: overwrite present fields, never add.
                    if let Some(u) = val.get("usage") {
                        apply_usage_overwrite(&mut self.usage, u);
                    }
                }
                "error" => {
                    let err_type = val
                        .get("error")
                        .and_then(|e| e.get("type"))
                        .and_then(Value::as_str)
                        .unwrap_or("stream_error");
                    self.stream_error = Some(err_type.to_string());
                }
                _ => {}
            }
        }

        self.current_event.clear();
        self.data_buf.clear();
        self.data_overflowed = false;
    }
}

fn apply_usage_overwrite(target: &mut TokenUsage, usage: &Value) {
    if let Some(v) = usage.get("input_tokens").and_then(Value::as_u64) {
        target.input_tokens = v;
    }
    if let Some(v) = usage.get("output_tokens").and_then(Value::as_u64) {
        target.output_tokens = v;
    }
    if let Some(v) = usage
        .get("cache_creation_input_tokens")
        .and_then(Value::as_u64)
    {
        target.cache_creation_input_tokens = v;
    }
    if let Some(v) = usage.get("cache_read_input_tokens").and_then(Value::as_u64) {
        target.cache_read_input_tokens = v;
    }
}

/// Extract token usage and model name from a non-streaming Anthropic JSON response.
pub fn parse_non_streaming_usage(body: &[u8]) -> (TokenUsage, Option<String>) {
    let mut usage = TokenUsage::default();
    let mut model = None;
    if let Ok(val) = serde_json::from_slice::<Value>(body) {
        if let Some(m) = val.get("model").and_then(Value::as_str) {
            model = Some(m.to_string());
        }
        if let Some(u) = val.get("usage") {
            apply_usage_overwrite(&mut usage, u);
        }
    }
    (usage, model)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SSE: &str = concat!(
        "event: message_start\r\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"model\":\"claude-haiku-5-5\",\"usage\":{\"input_tokens\":120,\"cache_creation_input_tokens\":300,\"cache_read_input_tokens\":1500,\"output_tokens\":1}}}\r\n",
        "\r\n",
        ": ping\r\n",
        "\r\n",
        "event: content_block_delta\r\n",
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"ආයුබෝවන් 🚀\"}}\r\n",
        "\r\n",
        "event: message_delta\r\n",
        "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":45}}\r\n",
        "\r\n",
        "event: message_delta\r\n",
        "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":92}}\r\n",
        "\r\n",
        "event: message_stop\r\n",
        "data: {\"type\":\"message_stop\"}\r\n",
        "\r\n"
    );

    #[test]
    fn sse_parser_produces_identical_totals_when_split_at_every_byte() {
        let mut whole = SseObserver::new();
        whole.feed(SAMPLE_SSE.as_bytes());
        whole.finish();

        assert_eq!(whole.usage.input_tokens, 120);
        assert_eq!(whole.usage.cache_creation_input_tokens, 300);
        assert_eq!(whole.usage.cache_read_input_tokens, 1500);
        // Cumulative overwrite: 92, NOT 1 + 45 + 92!
        assert_eq!(whole.usage.output_tokens, 92);
        assert_eq!(whole.model.as_deref(), Some("claude-haiku-5-5"));
        assert_eq!(whole.usage.effective_tokens(0.1), 120 + 92 + 300 + 150);

        // Now feed 1 byte at a time
        let mut byte_by_byte = SseObserver::new();
        for b in SAMPLE_SSE.as_bytes() {
            byte_by_byte.feed(&[*b]);
        }
        byte_by_byte.finish();

        assert_eq!(byte_by_byte.usage, whole.usage);
        assert_eq!(byte_by_byte.model, whole.model);
    }

    #[test]
    fn captures_mid_stream_error_event() {
        let mut obs = SseObserver::new();
        obs.feed(
            b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n",
        );
        obs.finish();
        assert_eq!(obs.stream_error.as_deref(), Some("overloaded_error"));
    }
}
