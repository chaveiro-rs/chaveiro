// SPDX-License-Identifier: GPL-3.0-or-later

//! `org.freedesktop.portal.GlobalShortcuts`, for Wayland.
//!
//! The desktop asks the user about the binding and may give it other keys than the ones
//! asked for. Each step answers with a `Response` signal on a request object named from a
//! token, so the signal is listened for before the call.

use std::collections::HashMap;
use std::thread;

use chaveiro_core::shortcut::{Shortcut, ShortcutKey};
use chaveiro_i18n::tr;
use zbus::blocking::{Connection, MessageIterator};
use zbus::message::Type;
use zbus::zvariant::{DynamicType, ObjectPath, OwnedValue, Value};
use zbus::{MatchRule, Message};

use super::ShortcutError;
use crate::worker::{Event, EventSink};

const PORTAL: &str = "org.freedesktop.portal.Desktop";
const PATH: &str = "/org/freedesktop/portal/desktop";
const SHORTCUTS: &str = "org.freedesktop.portal.GlobalShortcuts";
/// Names the binding in the session.
const ID: &str = "open";

type Options<'a> = HashMap<&'a str, Value<'a>>;

/// A binding, held while its connection to the session bus is open: the portal drops a
/// session whose connection closes.
pub(super) struct Binding(Option<Connection>);

impl Binding {
    /// Asks for `shortcut` on a thread of its own: the desktop may show a dialog.
    pub(super) fn new(shortcut: Shortcut, sink: &EventSink) -> Self {
        let sink = EventSink::clone(sink);
        let connection = match Connection::session() {
            Ok(connection) => connection,
            Err(error) => {
                let outcome = Err(ShortcutError::Failed(error.to_string()));
                sink(Event::ShortcutHeld { shortcut, outcome });
                return Self(None);
            }
        };
        let held = connection.clone();
        thread::spawn(move || {
            if let Err(error) = serve(&held, shortcut, &sink) {
                sink(Event::ShortcutHeld { shortcut, outcome: Err(error) });
            }
        });
        Self(Some(connection))
    }
}

impl Drop for Binding {
    fn drop(&mut self) {
        if let Some(connection) = self.0.take() {
            // Ends the thread's stream of signals as well.
            let _ = connection.close();
        }
    }
}

/// Binds `shortcut` and reports its presses until the connection closes.
fn serve(
    connection: &Connection,
    shortcut: Shortcut,
    sink: &EventSink,
) -> Result<(), ShortcutError> {
    // Activations are listened for before the binding exists, so none is missed.
    let activations = signals(connection, SHORTCUTS, "Activated", PATH)?;

    let token = "chaveiro_session";
    let results = request(connection, "chaveiro_create", |handle| {
        let options: Options<'_> =
            [("handle_token", handle.into()), ("session_handle_token", token.into())].into();
        ("CreateSession", (options,))
    })?;
    let session = results
        .get("session_handle")
        .and_then(|value| value.downcast_ref::<&str>().ok())
        .and_then(|path| ObjectPath::try_from(path.to_owned()).ok())
        .ok_or_else(|| ShortcutError::Failed("the portal named no session".to_owned()))?;

    let results = request(connection, "chaveiro_bind", |handle| {
        let description = tr!("Open chaveiro on its search field").to_owned();
        let binding: Options<'_> =
            [("description", description.into()), ("preferred_trigger", trigger(shortcut).into())]
                .into();
        let options: Options<'_> = [("handle_token", handle.into())].into();
        ("BindShortcuts", (&session, vec![(ID, binding)], "", options))
    })?;
    if !results.contains_key("shortcuts") {
        return Err(ShortcutError::Failed("the portal bound nothing".to_owned()));
    }
    sink(Event::ShortcutHeld { shortcut, outcome: Ok(()) });

    for message in activations.flatten() {
        let body = message.body();
        let Ok((of, id, _, _)) =
            body.deserialize::<(ObjectPath<'_>, &str, u64, HashMap<&str, OwnedValue>)>()
        else {
            continue;
        };
        if of == session && id == ID {
            // Wayland: there is no saying which window is in front.
            sink(Event::ShortcutPressed { front: None });
        }
    }
    Ok(())
}

/// Calls a method of the shortcuts portal, and gives the results of its request.
fn request<'t, B>(
    connection: &Connection,
    token: &'t str,
    call: impl FnOnce(&'t str) -> (&'static str, B),
) -> Result<HashMap<String, OwnedValue>, ShortcutError>
where
    B: serde::Serialize + DynamicType,
{
    let sender = connection
        .unique_name()
        .map(|name| name.trim_start_matches(':').replace('.', "_"))
        .unwrap_or_default();
    let path = format!("{PATH}/request/{sender}/{token}");
    let mut responses = signals(connection, "org.freedesktop.portal.Request", "Response", &path)?;
    let (method, body) = call(token);
    connection
        .call_method(Some(PORTAL), PATH, Some(SHORTCUTS), method, &body)
        .map_err(|error| refusal(&error))?;
    let response: Message = responses
        .next()
        .ok_or_else(|| ShortcutError::Failed("the portal did not answer".to_owned()))?
        .map_err(|error| refusal(&error))?;
    let (code, results) = response
        .body()
        .deserialize::<(u32, HashMap<String, OwnedValue>)>()
        .map_err(|error| refusal(&error))?;
    match code {
        0 => Ok(results),
        _ => Err(ShortcutError::Failed(tr!("the desktop did not bind it").to_owned())),
    }
}

fn signals(
    connection: &Connection,
    interface: &str,
    member: &str,
    path: &str,
) -> Result<MessageIterator, ShortcutError> {
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .interface(interface.to_owned())
        .and_then(|rule| rule.member(member.to_owned()))
        .and_then(|rule| rule.path(path.to_owned()))
        .map_err(|error| refusal(&error))?
        .build();
    MessageIterator::for_match_rule(rule, connection, None).map_err(|error| refusal(&error))
}

/// A desktop without the portal, or with one that has no shortcuts, answers that it knows
/// no such name, interface or method.
fn refusal(error: &zbus::Error) -> ShortcutError {
    let missing = matches!(error, zbus::Error::MethodError(name, ..) if [
        "org.freedesktop.DBus.Error.ServiceUnknown",
        "org.freedesktop.DBus.Error.UnknownInterface",
        "org.freedesktop.DBus.Error.UnknownMethod",
        "org.freedesktop.DBus.Error.UnknownObject",
    ]
    .contains(&name.as_str()));
    if missing { ShortcutError::Unsupported } else { ShortcutError::Failed(error.to_string()) }
}

/// The trigger as the XDG shortcuts specification writes it: `CTRL+ALT+k`.
fn trigger(shortcut: Shortcut) -> String {
    let mut trigger = String::new();
    for (held, name) in [
        (shortcut.ctrl, "CTRL+"),
        (shortcut.alt, "ALT+"),
        (shortcut.shift, "SHIFT+"),
        (shortcut.meta, "LOGO+"),
    ] {
        if held {
            trigger.push_str(name);
        }
    }
    match shortcut.key {
        ShortcutKey::Character(character) => trigger.push(character.to_ascii_lowercase()),
        ShortcutKey::Function(number) => trigger.push_str(&format!("F{number}")),
        ShortcutKey::Space => trigger.push_str("space"),
    }
    trigger
}

#[cfg(test)]
mod tests {
    use super::trigger;

    #[test]
    fn the_trigger_names_the_modifiers_and_the_keysym() {
        for (text, expected) in [
            ("Ctrl+Alt+K", "CTRL+ALT+k"),
            ("Shift+Super+Space", "SHIFT+LOGO+space"),
            ("Alt+F5", "ALT+F5"),
        ] {
            let received = text.parse().map(trigger);
            assert_eq!(received.as_deref(), Ok(expected), "(trigger of {text})");
        }
    }
}
