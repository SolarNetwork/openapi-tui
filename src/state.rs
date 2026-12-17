use std::{
  collections::{BTreeMap, HashMap, HashSet},
  env,
};

use color_eyre::eyre::{eyre, Result};
use openapi_31::v31::{Openapi, Operation, Server};

use crate::{
  app::error_chain,
  auth::{self, AuthScheme},
  response::Response,
};

/// About the longest a parser message in an error may be. A response that is one long string, such
/// as an error page or an encoded body, would otherwise fill the terminal.
const MAX_PARSE_MESSAGE_LENGTH: usize = 240;

#[derive(Default)]
pub struct State {
  pub openapi_input_source: String,
  pub openapi_spec: Openapi,
  pub openapi_operations: Vec<OperationItem>,
  pub active_operation_index: usize,
  pub active_tag_name: Option<String>,
  pub active_filter: String,
  pub input_mode: InputMode,
  pub responses: HashMap<String, Response>,
  pub pending_operations: HashSet<String>,
  pub spinner_frame: usize,
  pub global_headers: Vec<(String, String)>,
  pub auth_schemes: Vec<AuthScheme>,
  pub auth_values: HashMap<String, String>,
  pub global_security: Option<Vec<BTreeMap<String, Vec<String>>>>,
}

#[derive(Debug, Default, Clone)]
pub enum OperationItemType {
  #[default]
  Path,
  Webhook,
}

#[derive(Debug, Default, Clone)]
pub struct OperationItem {
  pub path: String,
  pub method: String,
  pub operation: Operation,
  pub r#type: OperationItemType,
}

#[derive(Default, PartialEq)]
pub enum InputMode {
  #[default]
  Normal,
  Insert,
  Command,
}

impl State {
  fn build(openapi_spec: Openapi, raw: &serde_yaml::Value, openapi_input_source: String) -> Self {
    let openapi_operations = openapi_spec
      .clone()
      .into_operations()
      .map(|(path, method, operation)| {
        if path.starts_with('/') {
          OperationItem { path, method, operation, r#type: OperationItemType::Path }
        } else {
          OperationItem { path, method, operation, r#type: OperationItemType::Webhook }
        }
      })
      .collect::<Vec<_>>();

    let auth_schemes = auth::parse_security_schemes(raw);
    let global_security = raw.get("security").and_then(auth::parse_security_requirements);

    Self {
      openapi_spec,
      openapi_input_source,
      openapi_operations,
      active_operation_index: 0,
      active_tag_name: None,
      active_filter: String::default(),
      input_mode: InputMode::Normal,
      responses: HashMap::default(),
      pending_operations: HashSet::default(),
      spinner_frame: 0,
      global_headers: Vec::new(),
      auth_schemes,
      auth_values: HashMap::default(),
      global_security,
    }
  }

  /// Parse a spec, or say why the content from `source` is not one.
  fn parse_spec(content: &str, source: &str) -> Result<(Openapi, serde_yaml::Value)> {
    let not_a_spec = |e: serde_yaml::Error| {
      eyre!("{source} is not an OpenAPI spec: {}", shorten(&e.to_string(), MAX_PARSE_MESSAGE_LENGTH))
    };
    let openapi_spec = serde_yaml::from_str::<Openapi>(content).map_err(not_a_spec)?;
    let raw = serde_yaml::from_str(content).map_err(not_a_spec)?;
    Ok((openapi_spec, raw))
  }

  async fn from_path(openapi_path: String) -> Result<Self> {
    let content = tokio::fs::read_to_string(&openapi_path)
      .await
      .map_err(|e| eyre!("cannot read the OpenAPI spec {openapi_path}: {e}"))?;
    let (openapi_spec, raw) = Self::parse_spec(&content, &openapi_path)?;
    Ok(Self::build(openapi_spec, &raw, openapi_path))
  }

  async fn from_url(openapi_url: reqwest::Url) -> Result<Self> {
    // an error page is not a spec, so say what the server answered rather than why it does not parse
    let cannot_fetch = |e: reqwest::Error| eyre!("cannot fetch the OpenAPI spec {openapi_url}: {}", error_chain(&e));
    let response = reqwest::get(openapi_url.clone()).await.map_err(cannot_fetch)?;
    if !response.status().is_success() {
      return Err(eyre!("cannot fetch the OpenAPI spec {openapi_url}: HTTP {}", response.status()));
    }
    let resp = response.text().await.map_err(cannot_fetch)?;
    let (mut openapi_spec, raw) = Self::parse_spec(&resp, openapi_url.as_str())?;
    if openapi_spec.servers.is_none() {
      let origin = openapi_url.origin().ascii_serialization();
      openapi_spec.servers = Some(vec![openapi_31::v31::Server::new(format!("{}/", origin))]);
    }
    Ok(Self::build(openapi_spec, &raw, openapi_url.to_string()))
  }

  pub async fn from_input(input: String, global_headers: Vec<(String, String)>) -> Result<Self> {
    let mut state = if let Ok(url) = reqwest::Url::parse(input.as_str()) {
      State::from_url(url).await?
    } else {
      State::from_path(input).await?
    };
    state.global_headers = global_headers;
    Ok(state)
  }

  pub fn effective_security(&self, operation: &Operation) -> Option<Vec<BTreeMap<String, Vec<String>>>> {
    if let Some(per_op) = &operation.security {
      Some(auth::parse_security_requirements_json(per_op))
    } else {
      self.global_security.clone()
    }
  }

  pub fn auth_scheme(&self, name: &str) -> Option<&AuthScheme> {
    self.auth_schemes.iter().find(|s| s.name == name)
  }

  pub fn get_operation(&self, operation_id: Option<String>) -> Option<&OperationItem> {
    self.openapi_operations.iter().find(|operation_item| operation_item.operation.operation_id.eq(&operation_id))
  }

  pub fn active_operation(&self) -> Option<&OperationItem> {
    if let Some(active_tag) = &self.active_tag_name {
      self
        .openapi_operations
        .iter()
        .filter(|flat_operation| {
          flat_operation.has_tag(active_tag) && flat_operation.path.contains(self.active_filter.as_str())
        })
        .nth(self.active_operation_index)
    } else {
      self
        .openapi_operations
        .iter()
        .filter(|flat_operation| flat_operation.path.contains(self.active_filter.as_str()))
        .nth(self.active_operation_index)
    }
  }

  pub fn operations_len(&self) -> usize {
    if let Some(active_tag) = &self.active_tag_name {
      self
        .openapi_operations
        .iter()
        .filter(|item| item.has_tag(active_tag) && item.path.contains(self.active_filter.as_str()))
        .count()
    } else {
      self
        .openapi_operations
        .iter()
        .filter(|flat_operation| flat_operation.path.contains(self.active_filter.as_str()))
        .count()
    }
  }

  fn default_url(server: &Server) -> String {
    let mut url = server.url.clone();
    if let Some(variables) = &server.variables {
      for (k, v) in variables {
        url = url.replace(format!("{{{}}}", k).as_str(), &v.default);
      }
    }
    url.trim_end_matches('/').to_string()
  }

  pub fn default_server_urls(&self, extra_servers: &Option<Vec<Server>>) -> Vec<String> {
    let mut result = vec![];
    if let Ok(url) = env::var("OPENAPI_TUI_DEFAULT_SERVER") {
      result.push(url.trim_end_matches('/').to_string());
    }

    extra_servers.iter().flatten().for_each(|server| {
      result.push(State::default_url(server));
    });

    self.openapi_spec.servers.iter().flatten().for_each(|server| {
      result.push(State::default_url(server));
    });

    if result.is_empty() {
      result.push("http://localhost".to_string());
    }
    result
  }
}

impl OperationItem {
  pub fn has_tag(&self, tag: &String) -> bool {
    self.operation.tags.as_ref().is_some_and(|tags| tags.contains(tag))
  }
}

/// `message`, cut to about `limit` characters. Its start and its end stay, since a parser names what
/// it found first, and what it expected and where last.
fn shorten(message: &str, limit: usize) -> String {
  let count = message.chars().count();
  if count <= limit {
    return message.to_string();
  }
  let tail = limit / 3;
  let head: String = message.chars().take(limit - tail).collect();
  let end: String = message.chars().skip(count - tail).collect();
  format!("{head} … {end}")
}

#[cfg(test)]
mod spec_loading_tests {
  use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
  };

  use super::*;

  const SPEC: &str = r#"{"openapi":"3.1.0","info":{"title":"Test","version":"1"},"paths":{}}"#;

  /// The URL of a server that answers one request with `status` and `body`.
  async fn serve_once(status: &'static str, body: &'static str) -> reqwest::Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
      let (mut socket, _) = listener.accept().await.unwrap();
      let mut request = [0u8; 4096];
      let _ = socket.read(&mut request).await;
      let response = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
      );
      socket.write_all(response.as_bytes()).await.unwrap();
    });
    reqwest::Url::parse(&format!("http://{address}/api-docs")).unwrap()
  }

  #[tokio::test]
  async fn a_spec_from_a_url_loads() {
    let url = serve_once("200 OK", SPEC).await;
    let state = State::from_url(url.clone()).await.unwrap();
    assert_eq!(state.openapi_input_source, url.as_str());
    assert_eq!(state.openapi_spec.info.title, "Test");
  }

  #[tokio::test]
  async fn an_error_status_is_named() {
    let url = serve_once("403 Forbidden", r#"{"status":403,"error":"Forbidden"}"#).await;
    let error = State::from_url(url.clone()).await.err().unwrap();
    assert_eq!(error.to_string(), format!("cannot fetch the OpenAPI spec {url}: HTTP 403 Forbidden"));
  }

  #[tokio::test]
  async fn a_response_that_is_not_a_spec_names_its_source() {
    let url = serve_once("200 OK", r#"{"success":false}"#).await;
    let error = State::from_url(url.clone()).await.err().unwrap().to_string();
    assert!(error.starts_with(&format!("{url} is not an OpenAPI spec: ")), "{error}");
    assert!(error.contains("missing field `openapi`"), "{error}");
  }

  #[tokio::test]
  async fn a_missing_file_is_named() {
    let error = State::from_path("no/such/spec.yaml".into()).await.err().unwrap().to_string();
    assert!(error.starts_with("cannot read the OpenAPI spec no/such/spec.yaml: "), "{error}");
  }

  #[test]
  fn a_long_parser_message_is_shortened() {
    let content = format!("\"{}\"", "eyJvcGVuYXBpIjoiMy4xLjAi".repeat(500));
    let error = State::parse_spec(&content, "spec.json").err().unwrap().to_string();
    assert!(error.starts_with("spec.json is not an OpenAPI spec: invalid type: string \"eyJ"), "{error}");
    assert!(error.contains("expected struct Openapi"), "{error}");
    assert!(error.chars().count() < 320, "{} characters", error.chars().count());
  }

  #[test]
  fn shorten_keeps_both_ends() {
    assert_eq!(shorten("short", 10), "short");
    assert_eq!(shorten("abcdefghijklmnopqrstuvwxyz", 9), "abcdef … xyz");
  }
}
