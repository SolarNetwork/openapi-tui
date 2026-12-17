use std::{collections::BTreeMap, fmt, sync::Arc};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use reqwest::header::{HeaderName, HeaderValue, AUTHORIZATION, COOKIE};

/// The values entered for one security scheme, by field name.
pub type AuthValues = BTreeMap<String, String>;

/// A security scheme implemented by the program running openapi-tui, such as a request signature
/// that has to be computed for each request.
pub trait AuthProvider: Send + Sync {
  /// Whether this provider implements a scheme from `components.securitySchemes`, given the
  /// scheme's name and its definition.
  fn handles(&self, name: &str, scheme: &serde_yaml::Value) -> bool;

  /// The scheme type shown in the authentication popup.
  fn label(&self) -> String;

  /// The inputs the authentication popup shows for the scheme.
  fn fields(&self) -> Vec<AuthField>;

  /// The values to start with, for example from the command line.
  fn initial_values(&self) -> AuthValues {
    AuthValues::new()
  }

  /// Change the built request just before it is sent or copied, for example to sign it. The
  /// values include each choice field's first choice when none was made. An error is shown in
  /// the status line, and the request is not sent.
  fn apply(&self, request: &mut reqwest::Request, values: &AuthValues) -> Result<(), String>;
}

/// An input of a security scheme in the authentication popup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthField {
  /// The key of the field's value in [`AuthValues`].
  pub name: String,
  pub label: String,
  pub kind: AuthFieldKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthFieldKind {
  Text,
  /// Masked, also while it is typed.
  Secret,
  /// One of the given values, the first being the default.
  Choice(Vec<String>),
}

impl AuthField {
  pub fn text(name: &str, label: &str) -> Self {
    Self { name: name.into(), label: label.into(), kind: AuthFieldKind::Text }
  }

  pub fn secret(name: &str, label: &str) -> Self {
    Self { name: name.into(), label: label.into(), kind: AuthFieldKind::Secret }
  }

  pub fn choice(name: &str, label: &str, choices: &[&str]) -> Self {
    Self {
      name: name.into(),
      label: label.into(),
      kind: AuthFieldKind::Choice(choices.iter().map(|c| c.to_string()).collect()),
    }
  }

  /// The field's value, or a choice field's first choice when none was made.
  pub fn value<'a>(&'a self, values: Option<&'a AuthValues>) -> Option<&'a str> {
    match (values.and_then(|values| values.get(&self.name)), &self.kind) {
      (Some(value), _) if !value.is_empty() => Some(value),
      (_, AuthFieldKind::Choice(choices)) => choices.first().map(String::as_str),
      _ => None,
    }
  }
}

/// A registered [`AuthProvider`], compared by identity.
#[derive(Clone)]
pub struct AuthProviderRef(pub Arc<dyn AuthProvider>);

impl fmt::Debug for AuthProviderRef {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("AuthProvider").field(&self.0.label()).finish()
  }
}

impl PartialEq for AuthProviderRef {
  fn eq(&self, other: &Self) -> bool {
    std::ptr::addr_eq(Arc::as_ptr(&self.0), Arc::as_ptr(&other.0))
  }
}

impl Eq for AuthProviderRef {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiKeyLocation {
  Header,
  Query,
  Cookie,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthKind {
  ApiKey {
    name: String,
    location: ApiKeyLocation,
  },
  HttpBearer,
  HttpBasic,
  /// A scheme that a registered [`AuthProvider`] implements.
  Provider(AuthProviderRef),
  Unsupported(String),
}

#[derive(Debug, Clone)]
pub struct AuthScheme {
  pub name: String,
  pub kind: AuthKind,
  /// The scheme's definition from `components.securitySchemes`.
  pub definition: serde_yaml::Value,
}

impl AuthKind {
  pub fn label(&self) -> String {
    match self {
      AuthKind::ApiKey { name, location } => {
        let loc = match location {
          ApiKeyLocation::Header => "header",
          ApiKeyLocation::Query => "query",
          ApiKeyLocation::Cookie => "cookie",
        };
        format!("apiKey ({loc} {name})")
      },
      AuthKind::HttpBearer => "http bearer".to_string(),
      AuthKind::HttpBasic => "http basic".to_string(),
      AuthKind::Provider(provider) => provider.0.label(),
      AuthKind::Unsupported(s) => format!("unsupported: {s}"),
    }
  }

  pub fn is_supported(&self) -> bool {
    !matches!(self, AuthKind::Unsupported(_))
  }

  /// The inputs the authentication popup shows for the scheme.
  pub fn fields(&self) -> Vec<AuthField> {
    match self {
      AuthKind::ApiKey { .. } => vec![AuthField::secret("value", "key")],
      AuthKind::HttpBearer => vec![AuthField::secret("token", "token")],
      AuthKind::HttpBasic => vec![AuthField::text("username", "username"), AuthField::secret("password", "password")],
      AuthKind::Provider(provider) => provider.0.fields(),
      AuthKind::Unsupported(_) => vec![],
    }
  }

  /// Whether every text and secret field has a value, so the scheme can be used.
  pub fn is_set(&self, values: Option<&AuthValues>) -> bool {
    let fields = self.fields();
    !fields.is_empty() && fields.iter().all(|field| field.value(values).is_some())
  }

  /// The values, with each choice field's first choice when none was made.
  pub fn values_with_defaults(&self, values: Option<&AuthValues>) -> AuthValues {
    let mut result = values.cloned().unwrap_or_default();
    for field in self.fields() {
      if let Some(value) = field.value(values) {
        result.insert(field.name.clone(), value.to_string());
      }
    }
    result
  }
}

pub fn parse_security_schemes(raw: &serde_yaml::Value) -> Vec<AuthScheme> {
  let Some(map) = raw.get("components").and_then(|c| c.get("securitySchemes")).and_then(|s| s.as_mapping()) else {
    return Vec::new();
  };

  let mut out = Vec::new();
  for (k, v) in map {
    let Some(name) = k.as_str() else { continue };
    let Some(obj) = v.as_mapping() else { continue };
    let ty = obj.get("type").and_then(|t| t.as_str()).unwrap_or("");
    let kind = match ty {
      "apiKey" => {
        let key_name = obj.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
        let location = match obj.get("in").and_then(|n| n.as_str()).unwrap_or("header") {
          "query" => ApiKeyLocation::Query,
          "cookie" => ApiKeyLocation::Cookie,
          _ => ApiKeyLocation::Header,
        };
        AuthKind::ApiKey { name: key_name, location }
      },
      "http" => {
        let scheme = obj.get("scheme").and_then(|n| n.as_str()).unwrap_or("").to_ascii_lowercase();
        match scheme.as_str() {
          "bearer" => AuthKind::HttpBearer,
          "basic" => AuthKind::HttpBasic,
          other => AuthKind::Unsupported(format!("http {other}")),
        }
      },
      "oauth2" | "openIdConnect" | "mutualTLS" => AuthKind::Unsupported(ty.to_string()),
      other => AuthKind::Unsupported(other.to_string()),
    };
    out.push(AuthScheme { name: name.to_string(), kind, definition: v.clone() });
  }
  out
}

/// Parse a `security` node (top-level or per-operation) into the list of OR-ed
/// requirement options. Each option is a map of `scheme_name -> scopes`.
pub fn parse_security_requirements(value: &serde_yaml::Value) -> Option<Vec<BTreeMap<String, Vec<String>>>> {
  let arr = value.as_sequence()?;
  let mut out: Vec<BTreeMap<String, Vec<String>>> = Vec::with_capacity(arr.len());
  for entry in arr {
    let Some(m) = entry.as_mapping() else { continue };
    let mut req = BTreeMap::new();
    for (k, v) in m {
      if let Some(name) = k.as_str() {
        let scopes = v
          .as_sequence()
          .map(|seq| seq.iter().filter_map(|s| s.as_str().map(String::from)).collect())
          .unwrap_or_default();
        req.insert(name.to_string(), scopes);
      }
    }
    out.push(req);
  }
  Some(out)
}

/// Parse `security` from `serde_json::Value` (used for per-operation entries
/// that openapi-31 already deserialized).
pub fn parse_security_requirements_json(
  value: &[BTreeMap<String, serde_json::Value>],
) -> Vec<BTreeMap<String, Vec<String>>> {
  value
    .iter()
    .map(|m| {
      m.iter()
        .map(|(k, v)| {
          let scopes = v
            .as_array()
            .map(|seq| seq.iter().filter_map(|s| s.as_str().map(String::from)).collect())
            .unwrap_or_default();
          (k.clone(), scopes)
        })
        .collect()
    })
    .collect()
}

/// Pick the first option whose schemes are ALL set, as `is_set` says. Returns the
/// names of the schemes to apply, or `None` if no option matches.
pub fn select_satisfied_option(
  options: &[BTreeMap<String, Vec<String>>],
  is_set: impl Fn(&str) -> bool,
) -> Option<Vec<&String>> {
  for opt in options {
    if opt.is_empty() {
      // Empty requirement = explicit no-auth; treat as satisfied with nothing.
      return Some(Vec::new());
    }
    if opt.keys().all(|name| is_set(name)) {
      return Some(opt.keys().collect());
    }
  }
  None
}

/// Apply a single resolved built-in scheme to a `reqwest::RequestBuilder`. A provider's scheme is
/// applied to the built request instead, by [`AuthProvider::apply`].
pub fn apply_scheme(
  request: reqwest::RequestBuilder,
  scheme: &AuthScheme,
  values: &AuthValues,
) -> reqwest::RequestBuilder {
  let field = |name: &str| values.get(name).map(String::as_str).unwrap_or_default();
  match &scheme.kind {
    AuthKind::ApiKey { name, location } => {
      let value = field("value");
      match location {
        ApiKeyLocation::Header => match (HeaderName::try_from(name.as_str()), HeaderValue::from_str(value)) {
          (Ok(n), Ok(v)) => request.header(n, v),
          _ => request,
        },
        ApiKeyLocation::Query => request.query(&[(name.as_str(), value)]),
        ApiKeyLocation::Cookie => match HeaderValue::from_str(&format!("{name}={value}")) {
          Ok(v) => request.header(COOKIE, v),
          Err(_) => request,
        },
      }
    },
    AuthKind::HttpBearer => match HeaderValue::from_str(&format!("Bearer {}", field("token"))) {
      Ok(v) => request.header(AUTHORIZATION, v),
      Err(_) => request,
    },
    AuthKind::HttpBasic => {
      let encoded = BASE64.encode(format!("{}:{}", field("username"), field("password")));
      match HeaderValue::from_str(&format!("Basic {encoded}")) {
        Ok(v) => request.header(AUTHORIZATION, v),
        Err(_) => request,
      }
    },
    AuthKind::Provider(_) | AuthKind::Unsupported(_) => request,
  }
}

/// Let registered providers implement the schemes they handle.
pub fn use_providers(schemes: &mut [AuthScheme], providers: &[Arc<dyn AuthProvider>]) {
  for scheme in schemes.iter_mut() {
    if let Some(provider) = providers.iter().find(|provider| provider.handles(&scheme.name, &scheme.definition)) {
      scheme.kind = AuthKind::Provider(AuthProviderRef(provider.clone()));
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn yaml(src: &str) -> serde_yaml::Value {
    serde_yaml::from_str(src).unwrap()
  }

  #[test]
  fn parses_apikey_and_http_schemes() {
    let v = yaml(
      r#"
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
    basicAuth:
      type: http
      scheme: basic
    apiKeyHeader:
      type: apiKey
      in: header
      name: X-API-Key
    apiKeyQuery:
      type: apiKey
      in: query
      name: api_key
    oauth:
      type: oauth2
"#,
    );
    let schemes = parse_security_schemes(&v);
    assert_eq!(schemes.len(), 5);
    let by_name: std::collections::HashMap<_, _> = schemes.iter().map(|s| (s.name.as_str(), &s.kind)).collect();
    assert_eq!(by_name["bearerAuth"], &AuthKind::HttpBearer);
    assert_eq!(by_name["basicAuth"], &AuthKind::HttpBasic);
    assert!(matches!(by_name["apiKeyHeader"], AuthKind::ApiKey { location: ApiKeyLocation::Header, .. }));
    assert!(matches!(by_name["apiKeyQuery"], AuthKind::ApiKey { location: ApiKeyLocation::Query, .. }));
    assert!(matches!(by_name["oauth"], AuthKind::Unsupported(_)));
  }

  #[test]
  fn select_satisfied_picks_first_complete_option() {
    let options = vec![
      [("a".to_string(), vec![]), ("b".to_string(), vec![])].into_iter().collect(),
      [("c".to_string(), vec![])].into_iter().collect(),
    ];
    let picked = select_satisfied_option(&options, |name| name == "c").unwrap();
    assert_eq!(picked, vec![&"c".to_string()]);
  }

  #[test]
  fn empty_requirement_is_explicit_no_auth() {
    let options: Vec<BTreeMap<String, Vec<String>>> = vec![BTreeMap::new()];
    let picked = select_satisfied_option(&options, |_| false).unwrap();
    assert!(picked.is_empty());
  }

  fn values(pairs: &[(&str, &str)]) -> AuthValues {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
  }

  fn built(scheme: &AuthScheme, values: &AuthValues) -> reqwest::Request {
    apply_scheme(reqwest::Client::new().get("http://localhost/x"), scheme, values).build().unwrap()
  }

  fn scheme(kind: AuthKind) -> AuthScheme {
    AuthScheme { name: "s".into(), kind, definition: serde_yaml::Value::Null }
  }

  #[test]
  fn basic_takes_username_and_password_fields() {
    let basic = scheme(AuthKind::HttpBasic);
    assert!(!basic.kind.is_set(Some(&values(&[("username", "alice")]))));
    let creds = values(&[("username", "alice"), ("password", "secret")]);
    assert!(basic.kind.is_set(Some(&creds)));
    assert_eq!(built(&basic, &creds).headers()[AUTHORIZATION], "Basic YWxpY2U6c2VjcmV0");
  }

  #[test]
  fn bearer_and_api_key_take_one_field() {
    let bearer = scheme(AuthKind::HttpBearer);
    assert_eq!(built(&bearer, &values(&[("token", "t")])).headers()[AUTHORIZATION], "Bearer t");
    let key = scheme(AuthKind::ApiKey { name: "api_key".into(), location: ApiKeyLocation::Query });
    assert_eq!(built(&key, &values(&[("value", "k")])).url().query(), Some("api_key=k"));
  }

  struct TestProvider;

  impl AuthProvider for TestProvider {
    fn handles(&self, _name: &str, scheme: &serde_yaml::Value) -> bool {
      scheme["scheme"].as_str() == Some("test-sig")
    }

    fn label(&self) -> String {
      "test signature".into()
    }

    fn fields(&self) -> Vec<AuthField> {
      vec![
        AuthField::text("id", "id"),
        AuthField::secret("key", "key"),
        AuthField::choice("alg", "algorithm", &["a1", "a2"]),
      ]
    }

    fn initial_values(&self) -> AuthValues {
      values(&[("id", "me")])
    }

    fn apply(&self, request: &mut reqwest::Request, values: &AuthValues) -> Result<(), String> {
      let signature = format!("{} {}", values["id"], values["alg"]);
      request.headers_mut().insert("x-signature", HeaderValue::from_str(&signature).map_err(|e| e.to_string())?);
      Ok(())
    }
  }

  #[test]
  fn providers_take_the_schemes_they_handle() {
    let mut schemes = parse_security_schemes(&yaml(
      r#"
components:
  securitySchemes:
    signed: { type: http, scheme: test-sig }
    bearerAuth: { type: http, scheme: bearer }
"#,
    ));
    let provider: Arc<dyn AuthProvider> = Arc::new(TestProvider);
    use_providers(&mut schemes, std::slice::from_ref(&provider));
    let by_name: std::collections::HashMap<_, _> = schemes.iter().map(|s| (s.name.as_str(), &s.kind)).collect();
    assert_eq!(by_name["signed"], &AuthKind::Provider(AuthProviderRef(provider)));
    assert_eq!(by_name["signed"].label(), "test signature");
    assert_eq!(by_name["bearerAuth"], &AuthKind::HttpBearer);
  }

  #[test]
  fn choice_fields_default_to_their_first_choice() {
    let kind = AuthKind::Provider(AuthProviderRef(Arc::new(TestProvider)));
    let entered = values(&[("id", "me")]);
    assert!(!kind.is_set(Some(&entered)));
    let entered = values(&[("id", "me"), ("key", "k")]);
    assert!(kind.is_set(Some(&entered)));
    assert_eq!(kind.values_with_defaults(Some(&entered)), values(&[("id", "me"), ("key", "k"), ("alg", "a1")]));
  }
}
