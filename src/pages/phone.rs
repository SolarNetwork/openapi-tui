use std::sync::Arc;

use color_eyre::eyre::{eyre, Result};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::prelude::*;
use tokio::sync::mpsc::UnboundedSender;

use crate::{
  action::Action,
  auth,
  config::Config,
  exporters,
  pages::Page,
  panes::{
    address::AddressPane, body_editor::BodyEditor, parameter_editor::ParameterEditor, response_viewer::ResponseViewer,
    Pane,
  },
  request::Request,
  state::{InputMode, OperationItem, State},
  tui::{Event, EventResponse},
};

#[derive(Default)]
pub struct Phone {
  operation_item: Arc<OperationItem>,
  command_tx: Option<UnboundedSender<Action>>,
  request_tx: Option<UnboundedSender<Request>>,
  config: Config,
  focused_pane_index: usize,
  panes: Vec<Box<dyn RequestPane>>,
  fullscreen_pane_index: Option<usize>,
}

pub trait RequestBuilder {
  fn path(&self, url: String) -> String {
    url
  }

  fn reqeust(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    request
  }
}

pub trait RequestPane: Pane + RequestBuilder {}

impl Phone {
  fn default_status_line() -> String {
    const ARROW: &str = symbols::scrollbar::HORIZONTAL.end;
    format!("[⏎ {ARROW} edit mode/execute request] [1-9 {ARROW} select items] [? {ARROW} help] [ESC {ARROW} close] [q {ARROW} quit]")
  }

  pub fn new(operation_item: OperationItem, request_tx: UnboundedSender<Request>, _state: &State) -> Result<Self> {
    let focused_border_style = Style::default().fg(Color::LightGreen);
    let operation_item = Arc::new(operation_item);

    Ok(Self {
      operation_item: operation_item.clone(),
      command_tx: None,
      request_tx: Some(request_tx),
      config: Config::default(),
      panes: vec![
        Box::new(AddressPane::for_operation(&operation_item, false, focused_border_style)),
        Box::new(ParameterEditor::new(operation_item.clone(), true, focused_border_style)),
        Box::new(BodyEditor::new(operation_item.clone(), false, focused_border_style)),
        Box::new(ResponseViewer::new(operation_item.clone(), false, focused_border_style)),
      ],
      focused_pane_index: 1,
      fullscreen_pane_index: None,
    })
  }

  fn build_request(&self, state: &State) -> Result<reqwest::Request> {
    let url = self.panes.iter().fold(self.operation_item.path.clone(), |url, pane| pane.path(url));
    let method = reqwest::Method::from_bytes(self.operation_item.method.as_bytes())?;
    let mut request_builder = self
      .panes
      .iter()
      .fold(reqwest::Client::new().request(method, url), |request_builder, pane| pane.reqeust(request_builder));

    let mut providers = vec![];
    if let Some(options) = state.effective_security(&self.operation_item.operation) {
      if let Some(picked) = auth::select_satisfied_option(&options, |name| state.auth_is_set(name)) {
        for scheme in picked.into_iter().filter_map(|name| state.auth_scheme(name)) {
          let values = scheme.kind.values_with_defaults(state.auth_values.get(&scheme.name));
          match &scheme.kind {
            auth::AuthKind::Provider(provider) => providers.push((provider, values)),
            _ => request_builder = auth::apply_scheme(request_builder, scheme, &values),
          }
        }
      }
    }

    let mut request = request_builder.build()?;
    for (provider, values) in providers {
      provider.0.apply(&mut request, &values).map_err(|e| eyre!(e))?;
    }
    Ok(request)
  }

  fn handle_commands(&self, command_args: String) -> Option<Action> {
    if command_args.eq("q") {
      return Some(Action::Quit);
    }
    if command_args.eq("send") || command_args.eq("s") {
      return Some(Action::Dial);
    }
    if command_args.eq("auth") {
      return Some(Action::Auth);
    }
    if command_args.eq("help") {
      return Some(Action::Help);
    }
    if let Some(rest) = command_args.strip_prefix("copy") {
      let fmt = rest.trim();
      let fmt = if fmt.is_empty() { "curl" } else { fmt };
      if fmt == "curl" || fmt == "httpie" {
        return Some(Action::Copy(fmt.to_string()));
      }
      return Some(Action::TimedStatusLine("invalid format. supported: curl, httpie".into(), 3));
    }
    if command_args.starts_with("query ") || command_args.starts_with("q ") {
      let command_parts = command_args.split(' ').filter(|item| !item.is_empty()).collect::<Vec<_>>();
      if command_parts.len() == 3 {
        if command_parts[1].eq("add") {
          return Some(Action::AddQuery(command_parts[2].into()));
        }
        if command_parts[1].eq("rm") {
          return Some(Action::RemoveQuery(command_parts[2].into()));
        }
      }
      return Some(Action::TimedStatusLine("invalid query args. query add/rm <query-name>".into(), 3));
    }
    if command_args.starts_with("header ") || command_args.starts_with("h ") {
      let command_parts = command_args.split(' ').filter(|item| !item.is_empty()).collect::<Vec<_>>();
      if command_parts.len() == 3 {
        if command_parts[1].eq("add") {
          return Some(Action::AddHeader(command_parts[2].into()));
        }
        if command_parts[1].eq("rm") {
          return Some(Action::RemoveHeader(command_parts[2].into()));
        }
      }
      return Some(Action::TimedStatusLine("invalid header args. header add/rm <query-name>".into(), 3));
    }
    if command_args.starts_with("request ") || command_args.starts_with("r ") {
      let command_parts = command_args.split(' ').filter(|item| !item.is_empty()).collect::<Vec<_>>();
      if command_parts.len() == 3 && command_parts[1].eq("open") {
        return Some(Action::OpenRequestPayload(command_parts[2].into()));
      }
      return Some(Action::TimedStatusLine("invalid request args. request open <payload-file-name>".into(), 3));
    }
    if command_args.starts_with("response ") || command_args.starts_with("s ") {
      let command_parts = command_args.split(' ').filter(|item| !item.is_empty()).collect::<Vec<_>>();
      if command_parts.len() == 3 && command_parts[1].eq("save") {
        return Some(Action::SaveResponsePayload(command_parts[2].into()));
      }
      return Some(Action::TimedStatusLine("invalid response args. response save <payload-file-name>".into(), 3));
    }
    if let Some(expr) = command_args.strip_prefix("jq ") {
      return Some(Action::ApplyJqQuery(expr.trim().to_string()));
    }
    if command_args.eq("jq") {
      return Some(Action::ApplyJqQuery(String::new()));
    }
    if let Some(term) = command_args.strip_prefix("search ") {
      return Some(Action::ApplySearch(term.trim().to_string()));
    }
    if command_args.eq("search") {
      return Some(Action::ApplySearch(String::new()));
    }
    Some(Action::TimedStatusLine(
      "unknown command. available: send, auth, copy, query, header, request, response, jq, search".into(),
      3,
    ))
  }
}

impl Page for Phone {
  fn init(&mut self, state: &State) -> Result<()> {
    for pane in self.panes.iter_mut() {
      pane.init(state)?;
    }
    Ok(())
  }

  fn focus(&mut self) -> Result<()> {
    if let Some(command_tx) = &self.command_tx {
      command_tx.send(Action::StatusLine(Self::default_status_line()))?;
    }
    Ok(())
  }

  fn register_action_handler(&mut self, tx: UnboundedSender<Action>) -> Result<()> {
    self.command_tx = Some(tx);
    Ok(())
  }

  fn register_config_handler(&mut self, config: Config) -> Result<()> {
    self.config = config;
    Ok(())
  }

  fn handle_key_events(&mut self, key: KeyEvent, state: &mut State) -> Result<Option<EventResponse<Action>>> {
    match state.input_mode {
      InputMode::Normal => {
        let response = match key.code {
          KeyCode::Esc => EventResponse::Stop(Action::HangUp(self.operation_item.operation.operation_id.clone())),
          KeyCode::Right | KeyCode::Char('l') | KeyCode::Char('L') => EventResponse::Stop(Action::FocusNext),
          KeyCode::Left | KeyCode::Char('h') | KeyCode::Char('H') => EventResponse::Stop(Action::FocusPrev),
          KeyCode::Down | KeyCode::Char('j') | KeyCode::Char('J') => EventResponse::Stop(Action::Down),
          KeyCode::Up | KeyCode::Char('k') | KeyCode::Char('K') => EventResponse::Stop(Action::Up),
          KeyCode::Char('f') | KeyCode::Char('F') => EventResponse::Stop(Action::ToggleFullScreen),
          KeyCode::Char(c) if ('1'..='9').contains(&c) => {
            EventResponse::Stop(Action::Tab(c.to_digit(10).unwrap_or(0) - 1))
          },
          KeyCode::Char(']') => EventResponse::Stop(Action::TabNext),
          KeyCode::Char('[') => EventResponse::Stop(Action::TabPrev),
          KeyCode::Char(',') => EventResponse::Stop(Action::PrevVariant),
          KeyCode::Char('.') => EventResponse::Stop(Action::NextVariant),
          KeyCode::Char('a') | KeyCode::Char('A') => EventResponse::Stop(Action::ToggleSchemaView),
          KeyCode::Enter => EventResponse::Stop(Action::Submit),
          KeyCode::Char(':') => EventResponse::Stop(Action::FocusFooter(":".into(), None)),
          _ => {
            return Ok(None);
          },
        };
        Ok(Some(response))
      },
      InputMode::Insert => {
        if let Some(pane) = self.panes.get_mut(self.focused_pane_index) {
          let response = pane.handle_events(Event::Key(key), state)?;
          return Ok(response);
        }
        Ok(None)
      },
      InputMode::Command => Ok(None),
    }
  }

  fn update(&mut self, action: Action, state: &mut State) -> Result<Option<Action>> {
    let mut actions: Vec<Option<Action>> = vec![];

    match action {
      Action::FocusNext => {
        let next_index = self.focused_pane_index.saturating_add(1) % self.panes.len();
        if let Some(pane) = self.panes.get_mut(self.focused_pane_index) {
          actions.push(pane.update(Action::UnFocus, state)?);
        }
        self.focused_pane_index = next_index;
        actions.push(Some(Action::StatusLine(Self::default_status_line())));
        if let Some(pane) = self.panes.get_mut(self.focused_pane_index) {
          actions.push(pane.update(Action::Focus, state)?);
        }
      },
      Action::FocusPrev => {
        let prev_index = self.focused_pane_index.saturating_add(self.panes.len() - 1) % self.panes.len();
        if let Some(pane) = self.panes.get_mut(self.focused_pane_index) {
          actions.push(pane.update(Action::UnFocus, state)?);
        }
        self.focused_pane_index = prev_index;
        actions.push(Some(Action::StatusLine(Self::default_status_line())));
        if let Some(pane) = self.panes.get_mut(self.focused_pane_index) {
          actions.push(pane.update(Action::Focus, state)?);
        }
      },
      Action::ToggleFullScreen => {
        self.fullscreen_pane_index = self.fullscreen_pane_index.map_or(Some(self.focused_pane_index), |_| None);
      },
      Action::Update => {
        for pane in self.panes.iter_mut() {
          actions.push(pane.update(action.clone(), state)?);
        }
      },
      Action::Dial => {
        if let Some(request_tx) = &self.request_tx {
          match self.build_request(state) {
            Ok(request) => request_tx.send(Request {
              request,
              operation_id: self.operation_item.operation.operation_id.clone().unwrap_or_default(),
            })?,
            Err(e) => actions.push(Some(Action::TimedStatusLine(format!("request not sent: {e:#}"), 5))),
          }
        }
      },
      Action::Copy(ref format) => {
        let request = match self.build_request(state) {
          Ok(request) => request,
          Err(e) => return Ok(Some(Action::TimedStatusLine(format!("request not copied: {e:#}"), 5))),
        };
        let rendered = match format.as_str() {
          "curl" => exporters::to_curl(&request),
          "httpie" => exporters::to_httpie(&request),
          _ => return Ok(Some(Action::TimedStatusLine("unknown copy format".into(), 2))),
        };
        let msg = match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(rendered)) {
          Ok(()) => format!("copied request as {format}"),
          Err(e) => format!("clipboard unavailable: {e}"),
        };
        actions.push(Some(Action::TimedStatusLine(msg, 2)));
      },
      Action::FocusFooter(..) => {
        if let Some(pane) = self.panes.get_mut(self.focused_pane_index) {
          actions.push(pane.update(Action::UnFocus, state)?);
        }
      },
      Action::FooterResult(cmd, Some(args)) if cmd.eq(":") => {
        if let Some(pane) = self.panes.get_mut(self.focused_pane_index) {
          pane.update(Action::Focus, state)?;
        }
        if let Some(action) = self.handle_commands(args) {
          match action {
            Action::TimedStatusLine(_, _) | Action::Auth | Action::Help | Action::Copy(_) | Action::Dial => {
              actions.push(Some(action));
            },
            _ => {
              for pane in self.panes.iter_mut() {
                actions.push(pane.update(action.clone(), state)?);
              }
            },
          }
        }
      },
      Action::FooterResult(_cmd, None) => {
        if let Some(pane) = self.panes.get_mut(self.focused_pane_index) {
          actions.push(pane.update(Action::Focus, state)?);
        }
      },
      _ => {
        if let Some(pane) = self.panes.get_mut(self.focused_pane_index) {
          actions.push(pane.update(action, state)?);
        }
      },
    }
    if let Some(tx) = &mut self.command_tx {
      actions.into_iter().flatten().for_each(|action| {
        tx.send(action).ok();
      });
    }
    Ok(None)
  }

  fn draw(&mut self, frame: &mut Frame<'_>, area: Rect, state: &State) -> Result<()> {
    let outer_layout =
      Layout::vertical(vec![Constraint::Max(3), self.panes[1].height_constraint(), self.panes[2].height_constraint()])
        .split(area);
    if let Some(fullscreen_pane_index) = self.fullscreen_pane_index {
      self.panes[fullscreen_pane_index].draw(frame, area, state)?;
    } else {
      let input_layout = Layout::horizontal(vec![Constraint::Fill(1), Constraint::Fill(1)]).split(outer_layout[1]);
      self.panes[0].draw(frame, outer_layout[0], state)?;
      self.panes[1].draw(frame, input_layout[0], state)?;
      self.panes[2].draw(frame, input_layout[1], state)?;
      self.panes[3].draw(frame, outer_layout[2], state)?;
    }
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::auth::{AuthField, AuthProvider, AuthValues};

  struct SigningProvider {
    fail: bool,
  }

  impl AuthProvider for SigningProvider {
    fn handles(&self, _name: &str, scheme: &serde_yaml::Value) -> bool {
      scheme["scheme"].as_str() == Some("test-sig")
    }

    fn label(&self) -> String {
      "test signature".into()
    }

    fn fields(&self) -> Vec<AuthField> {
      vec![AuthField::secret("key", "key")]
    }

    fn apply(&self, request: &mut reqwest::Request, values: &AuthValues) -> Result<(), String> {
      if self.fail {
        return Err("cannot sign".into());
      }
      let signature = format!("{}|{}", values["key"], request.url());
      request.headers_mut().insert("x-signature", signature.parse().map_err(|_| "bad header")?);
      Ok(())
    }
  }

  const SPEC: &str = r#"
openapi: 3.1.0
info: { title: Test, version: "1" }
servers: [{ url: "http://localhost:9999/api" }]
security: [{ signed: [] }]
components:
  securitySchemes:
    signed: { type: http, scheme: test-sig }
paths:
  /nodes:
    get:
      operationId: nodes
      responses: { "200": { description: OK } }
"#;

  fn build_request(provider: SigningProvider, key: Option<&str>) -> Result<reqwest::Request> {
    let mut state = State::from_spec_str(SPEC, "spec.yaml");
    state.register_auth_providers(&[Arc::new(provider)]);
    if let Some(key) = key {
      state.auth_values.insert("signed".into(), [("key".to_string(), key.to_string())].into());
    }
    let (request_tx, _request_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut phone = Phone::new(state.openapi_operations[0].clone(), request_tx, &state)?;
    phone.init(&state)?;
    phone.build_request(&state)
  }

  #[test]
  fn a_provider_changes_the_built_request() {
    let request = build_request(SigningProvider { fail: false }, Some("k")).unwrap();
    assert_eq!(request.headers()["x-signature"], "k|http://localhost:9999/api/nodes");
  }

  #[test]
  fn a_provider_without_values_is_not_used() {
    let request = build_request(SigningProvider { fail: true }, None).unwrap();
    assert!(request.headers().get("x-signature").is_none());
  }

  #[test]
  fn a_provider_error_stops_the_request() {
    let error = build_request(SigningProvider { fail: true }, Some("k")).unwrap_err();
    assert_eq!(error.to_string(), "cannot sign");
  }
}
