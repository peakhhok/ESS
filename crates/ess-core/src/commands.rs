//! 커스텀 명령어: command lines the user keeps to put into a terminal with one click.
//!
//! One list for the whole vault (not per server). A command is a single line; the app never adds
//! Enter, so what is put into the terminal is only typed there, never run. `{이름}` marks a value
//! the app asks for when the command is used.

use crate::error::{Error, Result};
use crate::model::{new_id, VaultData};
use serde::{Deserialize, Serialize};

/// Most commands kept.
pub const COMMANDS_MAX: usize = 500;
/// Longest name (characters).
pub const COMMAND_NAME_MAX: usize = 80;
/// Longest command line (characters).
pub const COMMAND_TEXT_MAX: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomCommand {
    pub id: String,
    /// What the block shows ("nginx 재시작").
    pub name: String,
    /// The command line itself. One line, no control characters.
    pub command: String,
}

/// A usable name or command: not empty, short enough, no control characters (a newline would run
/// the line when pasted into a shell).
fn clean(s: &str, max: usize) -> Option<String> {
    let t = s.trim();
    (!t.is_empty() && t.chars().count() <= max && !t.chars().any(|c| c.is_control())).then(|| t.to_string())
}

/// Whether a command read from a file is fine to keep.
pub fn command_is_sane(c: &CustomCommand) -> bool {
    clean(&c.id, 100).is_some() && clean(&c.name, COMMAND_NAME_MAX).is_some() && clean(&c.command, COMMAND_TEXT_MAX).is_some()
}

impl VaultData {
    /// Add a command (`id` `None`) or change one. Returns the command as stored.
    pub fn save_command(&mut self, id: Option<&str>, name: &str, command: &str) -> Result<CustomCommand> {
        let name = clean(name, COMMAND_NAME_MAX).ok_or_else(|| Error::Invalid("name must be 1-80 characters without control characters".into()))?;
        let command = clean(command, COMMAND_TEXT_MAX)
            .ok_or_else(|| Error::Invalid("command must be one line of at most 2000 characters".into()))?;
        match id {
            Some(id) => {
                let c = self.commands.iter_mut().find(|c| c.id == id).ok_or_else(|| Error::Invalid("no such command".into()))?;
                c.name = name;
                c.command = command;
                Ok(c.clone())
            }
            None => {
                if self.commands.len() >= COMMANDS_MAX {
                    return Err(Error::Invalid(format!("at most {COMMANDS_MAX} commands")));
                }
                let c = CustomCommand { id: new_id(), name, command };
                self.commands.push(c.clone());
                Ok(c)
            }
        }
    }

    pub fn delete_command(&mut self, id: &str) {
        self.commands.retain(|c| c.id != id);
    }

    /// Put the commands in the order of `ids` (ids not listed keep their relative order at the end).
    pub fn order_commands(&mut self, ids: &[String]) {
        let mut rest = std::mem::take(&mut self.commands);
        let mut out = Vec::with_capacity(rest.len());
        for id in ids {
            if let Some(i) = rest.iter().position(|c| &c.id == id) {
                out.push(rest.remove(i));
            }
        }
        out.append(&mut rest);
        self.commands = out;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_edit_delete_and_order() {
        let mut d = VaultData::default();
        let a = d.save_command(None, " 재시작 ", " sudo systemctl restart {서비스} ").unwrap();
        assert_eq!((a.name.as_str(), a.command.as_str()), ("재시작", "sudo systemctl restart {서비스}"));
        let b = d.save_command(None, "디스크", "df -h").unwrap();
        d.save_command(Some(&a.id), "재시작", "sudo systemctl restart nginx").unwrap();
        assert_eq!(d.commands[0].command, "sudo systemctl restart nginx");
        d.order_commands(std::slice::from_ref(&b.id));
        assert_eq!(d.commands.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["디스크", "재시작"]);
        d.delete_command(&b.id);
        assert_eq!(d.commands.len(), 1);
        assert!(d.save_command(Some("nope"), "x", "y").is_err());
    }

    #[test]
    fn newline_control_characters_empty_and_too_long_are_refused() {
        let mut d = VaultData::default();
        assert!(d.save_command(None, "a", "ls\nrm -rf /").is_err(), "a newline would run the line");
        assert!(d.save_command(None, "a", "l\rs").is_err());
        assert_eq!(d.save_command(None, "a", "ls\r\n").unwrap().command, "ls", "only the ends are trimmed");
        assert!(d.save_command(None, "a\tb", "ls").is_err());
        assert!(d.save_command(None, "", "ls").is_err());
        assert!(d.save_command(None, "a", "   ").is_err());
        assert!(d.save_command(None, &"가".repeat(81), "ls").is_err());
        assert!(d.save_command(None, "a", &"x".repeat(2001)).is_err());
        assert!(d.save_command(None, &"가".repeat(80), &"x".repeat(2000)).is_ok());
    }

    #[test]
    fn the_list_is_capped() {
        let mut d = VaultData::default();
        for i in 0..COMMANDS_MAX {
            d.save_command(None, &format!("c{i}"), "ls").unwrap();
        }
        assert!(d.save_command(None, "more", "ls").is_err());
    }

    #[test]
    fn an_older_vault_without_commands_loads_empty() {
        let d: VaultData = serde_json::from_str("{}").unwrap();
        assert!(d.commands.is_empty());
    }
}
