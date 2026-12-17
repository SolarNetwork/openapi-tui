use color_eyre::eyre::Result;
use crossterm::event::{Event, KeyCode, KeyEvent};
use ratatui::{prelude::*, widgets::*};
use tui_input::{backend::crossterm::EventHandler, Input};

use crate::{
  action::Action,
  auth::{AuthField, AuthFieldKind, AuthScheme},
  panes::Pane,
  state::{InputMode, State},
  tui::{EventResponse, Frame},
};

#[derive(Default)]
pub struct AuthPane {
  selected: usize,
  input: Input,
}

/// A row of the popup: a scheme, and one of its fields, if it has any.
struct PopupRow {
  scheme_index: usize,
  field: Option<AuthField>,
}

impl AuthPane {
  pub fn new(_state: &State) -> Self {
    Self { selected: 0, input: Input::default() }
  }

  fn rows(state: &State) -> Vec<PopupRow> {
    state
      .auth_schemes
      .iter()
      .enumerate()
      .flat_map(|(scheme_index, scheme)| {
        let fields = scheme.kind.fields();
        if fields.is_empty() {
          vec![PopupRow { scheme_index, field: None }]
        } else {
          fields.into_iter().map(|field| PopupRow { scheme_index, field: Some(field) }).collect()
        }
      })
      .collect()
  }

  fn selected_row(&self, state: &State) -> Option<(AuthScheme, Option<AuthField>)> {
    Self::rows(state)
      .into_iter()
      .nth(self.selected)
      .and_then(|row| state.auth_schemes.get(row.scheme_index).map(|scheme| (scheme.clone(), row.field)))
  }

  fn set_value(state: &mut State, scheme: &str, field: &str, value: String) {
    let values = state.auth_values.entry(scheme.to_string()).or_default();
    if value.is_empty() {
      values.remove(field);
    } else {
      values.insert(field.to_string(), value);
    }
    if values.is_empty() {
      state.auth_values.remove(scheme);
    }
  }

  fn display_value(field: &AuthField, value: &str) -> String {
    match field.kind {
      AuthFieldKind::Secret => "•".repeat(value.chars().count()),
      _ => value.to_string(),
    }
  }
}

impl Pane for AuthPane {
  fn height_constraint(&self) -> Constraint {
    Constraint::Fill(3)
  }

  fn handle_key_events(&mut self, key: KeyEvent, state: &mut State) -> Result<Option<EventResponse<Action>>> {
    match state.input_mode {
      InputMode::Normal => {
        let response = match key.code {
          KeyCode::Down | KeyCode::Char('j') => EventResponse::Stop(Action::Down),
          KeyCode::Up | KeyCode::Char('k') => EventResponse::Stop(Action::Up),
          KeyCode::Esc => EventResponse::Stop(Action::CloseAuth),
          KeyCode::Enter => EventResponse::Stop(Action::Submit),
          KeyCode::Char('d') => {
            if let Some((scheme, _)) = self.selected_row(state) {
              state.auth_values.remove(&scheme.name);
            }
            EventResponse::Stop(Action::Update)
          },
          _ => return Ok(Some(EventResponse::Stop(Action::Noop))),
        };
        Ok(Some(response))
      },
      InputMode::Insert => match key.code {
        KeyCode::Enter => Ok(Some(EventResponse::Stop(Action::Submit))),
        KeyCode::Esc => Ok(Some(EventResponse::Stop(Action::CloseAuth))),
        _ => {
          self.input.handle_event(&Event::Key(key));
          Ok(Some(EventResponse::Stop(Action::Noop)))
        },
      },
      InputMode::Command => Ok(Some(EventResponse::Stop(Action::Noop))),
    }
  }

  fn update(&mut self, action: Action, state: &mut State) -> Result<Option<Action>> {
    let row_count = Self::rows(state).len();
    match action {
      Action::Down if row_count > 0 => {
        self.selected = (self.selected + 1) % row_count;
      },
      Action::Up if row_count > 0 => {
        self.selected = (self.selected + row_count - 1) % row_count;
      },
      Action::Submit if state.input_mode == InputMode::Normal => match self.selected_row(state) {
        Some((scheme, None)) if !scheme.kind.is_supported() => {
          return Ok(Some(Action::TimedStatusLine("scheme type not supported".into(), 2)));
        },
        Some((scheme, Some(field))) => match &field.kind {
          AuthFieldKind::Choice(choices) if !choices.is_empty() => {
            let current = field.value(state.auth_values.get(&scheme.name)).unwrap_or_default();
            let next = choices.iter().position(|choice| choice == current).map_or(0, |i| (i + 1) % choices.len());
            Self::set_value(state, &scheme.name, &field.name, choices[next].clone());
          },
          AuthFieldKind::Choice(_) => {},
          AuthFieldKind::Text | AuthFieldKind::Secret => {
            let current = state
              .auth_values
              .get(&scheme.name)
              .and_then(|values| values.get(&field.name))
              .cloned()
              .unwrap_or_default();
            self.input = self.input.clone().with_value(current);
            state.input_mode = InputMode::Insert;
          },
        },
        _ => {},
      },
      Action::Submit if state.input_mode == InputMode::Insert => {
        if let Some((scheme, Some(field))) = self.selected_row(state) {
          Self::set_value(state, &scheme.name, &field.name, self.input.value().to_string());
        }
        self.input.reset();
        state.input_mode = InputMode::Normal;
      },
      _ => {},
    }
    Ok(None)
  }

  fn draw(&mut self, frame: &mut Frame<'_>, area: Rect, state: &State) -> Result<()> {
    frame.render_widget(Clear, area);
    let inner = area.inner(Margin { horizontal: 1, vertical: 1 });
    let rows = Self::rows(state);

    // Size the columns to their content, and lay them out as the table does, so that the input
    // can be drawn over the value column.
    let widest = |widths: &mut dyn Iterator<Item = usize>| widths.max().unwrap_or_default() as u16;
    let widths = [
      Constraint::Length(widest(&mut state.auth_schemes.iter().map(|scheme| scheme.name.chars().count()))),
      Constraint::Length(widest(&mut state.auth_schemes.iter().map(|scheme| scheme.kind.label().chars().count()))),
      Constraint::Length(widest(
        &mut rows.iter().filter_map(|row| row.field.as_ref()).map(|f| f.label.chars().count()),
      )),
      Constraint::Min(8),
    ];
    let highlight_symbol = symbols::scrollbar::HORIZONTAL.end;
    let highlight_width = Span::raw(highlight_symbol).width() as u16;
    let columns = Layout::horizontal(widths).flex(layout::Flex::Start).spacing(1).split(Rect {
      x: inner.x + highlight_width,
      width: inner.width.saturating_sub(highlight_width),
      ..inner
    });

    let table_rows = rows.iter().enumerate().map(|(i, row)| {
      let scheme = &state.auth_schemes[row.scheme_index];
      let first_of_scheme = i == 0 || rows[i - 1].scheme_index != row.scheme_index;
      let values = state.auth_values.get(&scheme.name);
      let value_cell = match (&row.field, state.input_mode == InputMode::Insert && i == self.selected) {
        (_, true) | (None, _) => Span::default(),
        (Some(field), false) => match field.value(values) {
          Some(value) => Span::styled(Self::display_value(field, value), Style::default().fg(Color::LightGreen)),
          None => Span::styled("(unset)", Style::default().dim()),
        },
      };
      let name_style = if scheme.kind.is_supported() { Style::default() } else { Style::default().dim() };
      let (name, label) =
        if first_of_scheme { (scheme.name.clone(), scheme.kind.label()) } else { (String::new(), String::new()) };
      Row::new(vec![
        Cell::from(Span::styled(name, name_style)),
        Cell::from(Span::styled(label, Style::default().fg(Color::LightCyan))),
        Cell::from(row.field.as_ref().map(|field| field.label.clone()).unwrap_or_default()),
        Cell::from(value_cell),
      ])
    });

    let table = Table::new(table_rows, widths)
      .flex(layout::Flex::Start)
      .column_spacing(1)
      .highlight_symbol(highlight_symbol)
      .highlight_spacing(HighlightSpacing::Always)
      .row_highlight_style(Style::default().add_modifier(Modifier::BOLD));
    let mut table_state = TableState::default().with_selected(Some(self.selected));
    frame.render_stateful_widget(table, inner, &mut table_state);

    if state.input_mode == InputMode::Insert {
      let input_area = Rect { y: inner.y + self.selected as u16, height: 1, ..columns[3] };
      let shown = match rows.get(self.selected).and_then(|row| row.field.as_ref()) {
        Some(field) => Self::display_value(field, self.input.value()),
        None => self.input.value().to_string(),
      };
      let scroll = self.input.visual_scroll(input_area.width as usize);
      let input = Paragraph::new(Line::from(vec![Span::styled(shown, Style::default().fg(Color::LightBlue))]))
        .scroll((0, scroll as u16));
      frame.set_cursor_position(Position::new(
        input_area.x + self.input.visual_cursor().saturating_sub(scroll) as u16,
        input_area.y,
      ));
      frame.render_widget(input, input_area);
    }

    let title = if state.auth_schemes.is_empty() {
      " Authentication — no security schemes in spec "
    } else {
      " Authentication — [⏎ edit/next choice] [d clear scheme] [Esc close] "
    };
    frame.render_widget(Block::default().borders(Borders::ALL).title(title), area);

    if state.auth_schemes.is_empty() {
      frame.render_widget(
        Paragraph::new("This API does not declare any securitySchemes.").style(Style::default().dim()),
        inner,
      );
    }
    Ok(())
  }
}
