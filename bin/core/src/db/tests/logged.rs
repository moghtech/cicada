//! The log lines that a test causes ([Logged]).

use std::{
  cell::RefCell, fmt::Write as _, marker::PhantomData, sync::Once,
};

use tracing::{
  Event, Metadata, Subscriber,
  field::{Field, Visit},
  span,
  subscriber::Interest,
};

thread_local! {
  /// The lines of the [Logged] on this thread, if there is one.
  static LINES: RefCell<Option<Vec<String>>> =
    const { RefCell::new(None) };
}

/// Keeps the log lines that Core writes on this thread, from
/// [Logged::start] until the drop of the value. These include the
/// lines of the tasks that a `#[tokio::test]` or a db suite starts,
/// because they stay on its thread.
pub(crate) struct Logged(PhantomData<*const ()>);

impl Logged {
  pub(crate) fn start() -> Logged {
    // One subscriber for the whole test process, not one for this
    // thread (`set_default`): tracing asks the thread which reaches
    // a log line first whether anyone listens to it. Another test's
    // thread would answer no, and the line be missing here.
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
      tracing::subscriber::set_global_default(Recorder)
        .expect("the test process has another tracing subscriber");
    });
    LINES.with(|lines| lines.replace(Some(Vec::new())));
    Logged(PhantomData)
  }

  /// Gets the new lines, each as `<LEVEL> <message>` with
  /// ` <field>=<value>` for each field.
  pub(crate) fn take(&self) -> Vec<String> {
    LINES.with(|lines| {
      lines.replace(Some(Vec::new())).unwrap_or_default()
    })
  }
}

impl Drop for Logged {
  fn drop(&mut self) {
    LINES.with(|lines| lines.take());
  }
}

struct Recorder;

impl Subscriber for Recorder {
  /// Not one time for all threads: the thread that writes a line
  /// tells if a [Logged] keeps it.
  fn register_callsite(
    &self,
    _: &'static Metadata<'static>,
  ) -> Interest {
    Interest::sometimes()
  }
  fn enabled(&self, metadata: &Metadata<'_>) -> bool {
    metadata.is_event()
      && metadata.target().starts_with(env!("CARGO_CRATE_NAME"))
      && LINES
        .try_with(|lines| lines.borrow().is_some())
        .unwrap_or_default()
  }
  fn event(&self, event: &Event<'_>) {
    // Formatted before the borrow: a `Display` may log itself.
    let mut line = Line::default();
    event.record(&mut line);
    let line = format!(
      "{} {}{}",
      event.metadata().level(),
      line.message,
      line.fields
    );
    LINES.with(|lines| {
      if let Some(lines) = lines.borrow_mut().as_mut() {
        lines.push(line);
      }
    });
  }
  // No span is enabled.
  fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
    span::Id::from_u64(1)
  }
  fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
  fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
  fn enter(&self, _: &span::Id) {}
  fn exit(&self, _: &span::Id) {}
}

#[derive(Default)]
struct Line {
  message: String,
  fields: String,
}

impl Visit for Line {
  fn record_debug(
    &mut self,
    field: &Field,
    value: &dyn std::fmt::Debug,
  ) {
    let _ = match field.name() {
      "message" => write!(self.message, "{value:?}"),
      name => write!(self.fields, " {name}={value:?}"),
    };
  }
}
