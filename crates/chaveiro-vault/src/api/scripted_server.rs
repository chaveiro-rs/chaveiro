// SPDX-License-Identifier: GPL-3.0-or-later

//! A named fake of the server for tests: plays back scripted responses in order and
//! records every request.

use std::collections::VecDeque;
use std::sync::Mutex;

use zeroize::Zeroizing;

use super::{HttpRequest, HttpResponse, HttpTransport, Method, TransportError};

/// Base URL the fake answers on.
pub(crate) const BASE: &str = "https://vault.test";

/// What makes the body of an [`Answer::Echo`] from the requests received so far.
type EchoBody = Box<dyn Fn(&[RecordedRequest]) -> String + Send>;

/// One scripted answer.
enum Answer {
    Response {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Failure(TransportError),
    /// A 200 whose body is made from the requests received so far, for a sync that echoes
    /// what a write sent.
    Echo(EchoBody),
}

struct Exchange {
    method: Method,
    path: String,
    answer: Answer,
}

/// A request as the fake received it.
#[derive(Debug, Clone)]
pub(crate) struct RecordedRequest {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: String,
    pub(crate) response_limit: usize,
}

impl RecordedRequest {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The value of form field `name` in a urlencoded body, decoded.
    pub(crate) fn form_field(&self, name: &str) -> Option<String> {
        self.body.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key == name).then(|| percent_decode(value))
        })
    }

    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            out.push(u8::from_str_radix(&text[index + 1..index + 3], 16).unwrap());
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// The fake server. Requests must arrive in the scripted order; a request that does not
/// match the next expectation gets a `Protocol` transport error naming both, so the test
/// fails with a message that says what went wrong.
pub(crate) struct ScriptedServer {
    script: Mutex<VecDeque<Exchange>>,
    log: Mutex<Vec<RecordedRequest>>,
}

impl ScriptedServer {
    pub(crate) fn new() -> Self {
        Self { script: Mutex::new(VecDeque::new()), log: Mutex::new(Vec::new()) }
    }

    /// Expects `method path` next and answers with `status` and `body`.
    pub(crate) fn expect(&self, method: Method, path: &str, status: u16, body: &str) -> &Self {
        self.expect_with_headers(method, path, status, &[], body)
    }

    pub(crate) fn expect_with_headers(
        &self,
        method: Method,
        path: &str,
        status: u16,
        headers: &[(&str, &str)],
        body: &str,
    ) -> &Self {
        let headers =
            headers.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect();
        self.script.lock().unwrap().push_back(Exchange {
            method,
            path: path.to_owned(),
            answer: Answer::Response { status, headers, body: body.as_bytes().to_vec() },
        });
        self
    }

    /// Expects `method path` next and answers it with a file.
    pub(crate) fn expect_bytes(&self, method: Method, path: &str, body: Vec<u8>) -> &Self {
        self.script.lock().unwrap().push_back(Exchange {
            method,
            path: path.to_owned(),
            answer: Answer::Response { status: 200, headers: Vec::new(), body },
        });
        self
    }

    /// Expects `method path` next and fails it with `error`.
    pub(crate) fn expect_failure(
        &self,
        method: Method,
        path: &str,
        error: TransportError,
    ) -> &Self {
        self.script.lock().unwrap().push_back(Exchange {
            method,
            path: path.to_owned(),
            answer: Answer::Failure(error),
        });
        self
    }

    /// Expects `method path` next and answers 200 with what `body` makes of the requests
    /// received so far.
    pub(crate) fn expect_echo(
        &self,
        method: Method,
        path: &str,
        body: impl Fn(&[RecordedRequest]) -> String + Send + 'static,
    ) -> &Self {
        self.script.lock().unwrap().push_back(Exchange {
            method,
            path: path.to_owned(),
            answer: Answer::Echo(Box::new(body)),
        });
        self
    }

    /// Every request received so far.
    pub(crate) fn requests(&self) -> Vec<RecordedRequest> {
        self.log.lock().unwrap().clone()
    }

    /// The last request received.
    pub(crate) fn last_request(&self) -> RecordedRequest {
        self.log.lock().unwrap().last().cloned().unwrap()
    }

    /// Panics unless every scripted exchange happened.
    pub(crate) fn assert_done(&self) {
        let script = self.script.lock().unwrap();
        let left: Vec<String> = script
            .iter()
            .map(|exchange| format!("{} {}", exchange.method.as_str(), exchange.path))
            .collect();
        assert!(left.is_empty(), "expected every scripted request | received none for: {left:?}");
    }
}

impl HttpTransport for ScriptedServer {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let path = request.url.strip_prefix(BASE).unwrap_or(&request.url).to_owned();
        self.log.lock().unwrap().push(RecordedRequest {
            method: request.method,
            path: path.clone(),
            headers: request
                .headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.to_string()))
                .collect(),
            body: String::from_utf8_lossy(&request.body).into_owned(),
            response_limit: request.response_limit,
        });
        let Some(exchange) = self.script.lock().unwrap().pop_front() else {
            return Err(TransportError::Protocol {
                detail: format!(
                    "scripted server: expected no more requests | received: {} {path}",
                    request.method.as_str()
                ),
            });
        };
        if exchange.method != request.method || exchange.path != path {
            return Err(TransportError::Protocol {
                detail: format!(
                    "scripted server: expected {} {} | received: {} {path}",
                    exchange.method.as_str(),
                    exchange.path,
                    request.method.as_str()
                ),
            });
        }
        match exchange.answer {
            Answer::Failure(error) => Err(error),
            Answer::Echo(body) => {
                let body = body(&self.log.lock().unwrap());
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: Zeroizing::new(body.into_bytes()),
                })
            }
            Answer::Response { status, headers, body } => {
                if body.len() > request.response_limit {
                    return Err(TransportError::BodyTooLarge { limit: request.response_limit });
                }
                Ok(HttpResponse { status, headers, body: Zeroizing::new(body) })
            }
        }
    }
}
