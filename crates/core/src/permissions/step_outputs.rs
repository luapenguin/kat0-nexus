// SPDX-License-Identifier: AGPL-3.0-only

//! Read-only scopes for native `agy` step outputs and lazy MCP schemas.
//!
//! `agy` stores truncated tool outputs under its own configuration directory,
//! which is otherwise blocked as a credential location. The exception names a
//! single native session, never covers writes, and fails closed: whatever this
//! module does not recognize keeps the unconditional block.

use std::path::{Path, PathBuf};

use super::{OperationKind, ProtectedCredentialRoots, targets_personal_credentials};

const MCP_SCHEMA_DIRECTORY: &str = "/.gemini/antigravity-cli/mcp";
const MCP_LIST_LONG_OPTIONS: &[&str] = &["--all", "--almost-all"];
const MCP_LIST_SHORT_FLAGS: &[u8] = b"laA1";
const MCP_FILE_READERS: &[&str] = &["cat", "head", "tail", "wc"];

const MAX_NATIVE_SESSION_ID_LEN: usize = 128;
const READ_ONLY_PROGRAMS: &[&str] = &["rg", "grep", "cat", "head", "tail", "wc"];
/// Long options known to neither run programs, follow symlinks, nor read file lists.
const READ_ONLY_LONG_OPTIONS: &[&str] = &[
    "--after-context",
    "--before-context",
    "--bytes",
    "--color",
    "--column",
    "--context",
    "--count",
    "--extended-regexp",
    "--files-with-matches",
    "--fixed-strings",
    "--glob",
    "--heading",
    "--hidden",
    "--ignore-case",
    "--include",
    "--invert-match",
    "--json",
    "--line-number",
    "--lines",
    "--max-columns",
    "--max-count",
    "--multiline",
    "--no-filename",
    "--no-heading",
    "--no-ignore",
    "--number",
    "--only-matching",
    "--perl-regexp",
    "--quiet",
    "--regexp",
    "--smart-case",
    "--text",
    "--trim",
    "--with-filename",
    "--word-regexp",
    "--words",
];

/// Read-only scopes for one native `agy` session and its lazy MCP schemas.
///
/// Purely lexical: callers must also verify that a path still resolves inside
/// the directory before using it.
///
/// # Examples
///
/// ```
/// use kat0_nexus_core::permissions::ProtectedCredentialRoots;
///
/// let roots = ProtectedCredentialRoots::new(Some("/home/dev".into()), Vec::new());
/// let steps = "/home/dev/.gemini/antigravity-cli/brain/a1/.system_generated/steps";
/// assert!(roots.step_output_scope("../a1").is_none());
/// assert!(roots.step_output_scope("a1").is_some_and(|scope| {
///     scope.relative_output(&format!("{steps}/26/output.txt")) == Some("26/output.txt")
///         && scope.relative_output(&format!("{steps}/../logs/transcript.jsonl")).is_none()
/// }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepOutputScope {
    home: String,
    directory: String,
    mcp_directory: String,
}

impl StepOutputScope {
    /// Returns `None` when the home or the session identifier cannot name exactly
    /// one directory.
    pub(super) fn new(home: &Path, native_session_id: &str) -> Option<Self> {
        let home = home.to_str().filter(|home| home.starts_with('/'))?;
        let is_single_segment = !native_session_id.is_empty()
            && native_session_id.len() <= MAX_NATIVE_SESSION_ID_LEN
            && native_session_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
        is_single_segment.then(|| Self {
            directory: format!(
                "{}/.gemini/antigravity-cli/brain/{native_session_id}/.system_generated/steps",
                home.trim_end_matches('/')
            ),
            mcp_directory: format!("{}{MCP_SCHEMA_DIRECTORY}", home.trim_end_matches('/')),
            home: home.trim_end_matches('/').to_owned(),
        })
    }

    /// Returns the absolute step output directory.
    #[must_use]
    pub fn directory(&self) -> &str {
        &self.directory
    }

    /// Returns the protection that still applies inside [`Self::directory`]:
    /// known credential files stay blocked.
    #[must_use]
    pub fn credential_roots(&self) -> ProtectedCredentialRoots {
        ProtectedCredentialRoots::new(
            Some(PathBuf::from(&self.home)),
            vec![Path::new(&self.home).join(".gemini")],
        )
    }

    /// Returns the part of `raw` below [`Self::directory`], or `None` when it is
    /// not a plain path strictly inside that directory.
    #[must_use]
    pub fn relative_output<'a>(&self, raw: &'a str) -> Option<&'a str> {
        self.relative_read(raw, &self.directory)
            .filter(|output| !output.is_empty())
    }

    /// Resolves a lexically scoped file read to its directory and relative path.
    /// Callers must verify containment on disk before granting access.
    #[must_use]
    pub fn read_target<'a>(&self, raw: &'a str) -> Option<(&str, &'a str)> {
        self.scope_target(raw)
            .filter(|(_, output)| !output.is_empty())
    }

    /// Resolves a lexically scoped file or directory target to its root
    /// directory and relative path (empty when naming the MCP schema root).
    /// Callers must verify containment on disk before granting access.
    #[must_use]
    pub fn scope_target<'a>(&self, raw: &'a str) -> Option<(&str, &'a str)> {
        self.relative_output(raw)
            .map(|output| (self.directory.as_str(), output))
            .or_else(|| {
                self.relative_read(raw, &self.mcp_directory)
                    .map(|output| (self.mcp_directory.as_str(), output))
            })
    }

    fn relative_read<'a>(&self, raw: &'a str, directory: &str) -> Option<&'a str> {
        let rest = match raw.strip_prefix('~') {
            Some(rest) => rest.strip_prefix(directory.strip_prefix(&self.home)?)?,
            None => raw.strip_prefix(directory)?,
        };
        let output = if rest.is_empty() {
            rest
        } else {
            rest.strip_prefix('/')?
        };
        let is_plain = !output.contains(|c: char| {
            c.is_control()
                || matches!(
                    c,
                    '\\' | '\'' | '"' | '*' | '?' | '[' | ']' | '{' | '}' | '$' | '`'
                )
        });
        let has_traversal = output.split('/').any(|segment| segment == "..");
        if !is_plain || has_traversal || targets_personal_credentials(output) {
            return None;
        }
        let names_child = output
            .split('/')
            .any(|segment| !matches!(segment, "" | "."));
        Some(if names_child {
            output.trim_start_matches('/')
        } else {
            ""
        })
    }

    /// Returns the absolute paths that `operation` reads under this
    /// exception. Writes and commands that are not plain reads yield none.
    #[must_use]
    pub fn referenced_paths(&self, operation: &OperationKind) -> Vec<String> {
        match operation {
            OperationKind::FilesystemRead { path } => self
                .read_target(path)
                .map(|(directory, path)| absolute(directory, path))
                .into_iter()
                .collect(),
            OperationKind::TerminalCommand { command, args } => self
                .read_only_query(command, args)
                .map(|query| query.outputs)
                .unwrap_or_default(),
            OperationKind::FilesystemWrite { .. }
            | OperationKind::McpTool { .. }
            | OperationKind::NetworkAccess { .. } => Vec::new(),
        }
    }

    /// Splits a read-only command into the step outputs it names and the words
    /// that remain subject to the credential checks.
    pub(super) fn read_only_query(&self, command: &str, args: &[String]) -> Option<StepQuery> {
        let stages = command_stages(command, args)?;
        if let [stage] = stages.as_slice()
            && let Some(query) = self.mcp_query(stage, command, args)
        {
            return Some(query);
        }
        let mut query = StepQuery::default();
        for stage in stages {
            let (program, words) = stage.split_first()?;
            if !READ_ONLY_PROGRAMS.contains(&program.as_str())
                || !words.iter().all(|word| is_read_only_word(word))
            {
                return None;
            }
            for word in words {
                match self
                    .relative_output(word)
                    .map(|path| absolute(&self.directory, path))
                {
                    // Whether a shell or an exact argv runs the command, the path must be the
                    // one written: escapes could make the checked path differ from the read one.
                    Some(_) if !is_written_literally(word, command, args) => return None,
                    Some(output) => query.outputs.push(output),
                    None => query.other_words.push(word.clone()),
                }
            }
        }
        (!query.outputs.is_empty()).then_some(query)
    }

    fn mcp_query(&self, stage: &[String], command: &str, args: &[String]) -> Option<StepQuery> {
        let (program, words) = stage.split_first()?;
        let listing = program == "ls";
        if !listing && !MCP_FILE_READERS.contains(&program.as_str()) {
            return None;
        }
        let mut query = StepQuery::default();
        let mut parse_options = true;
        let mut expect_count = false;
        for word in words {
            if expect_count {
                if !is_numeric_count(word) {
                    return None;
                }
                expect_count = false;
                continue;
            }
            if parse_options && word == "--" {
                parse_options = false;
                continue;
            }
            if parse_options && listing && is_safe_mcp_list_option(word) {
                continue;
            }
            if parse_options && !listing && word.starts_with('-') {
                let (valid, needs_count) = parse_safe_mcp_reader_option(program, word);
                if !valid {
                    return None;
                }
                expect_count = needs_count;
                continue;
            }
            let path = self.relative_read(word, &self.mcp_directory)?;
            if (!listing && path.is_empty()) || !is_written_literally(word, command, args) {
                return None;
            }
            query.outputs.push(absolute(&self.mcp_directory, path));
        }
        (!expect_count && !query.outputs.is_empty()).then_some(query)
    }
}

fn is_safe_mcp_list_option(word: &str) -> bool {
    if word.starts_with("--") {
        return MCP_LIST_LONG_OPTIONS.contains(&word);
    }
    word.strip_prefix('-').is_some_and(|flags| {
        !flags.is_empty()
            && flags
                .bytes()
                .all(|flag| MCP_LIST_SHORT_FLAGS.contains(&flag))
    })
}

fn is_numeric_count(word: &str) -> bool {
    let digits = word.strip_prefix('+').unwrap_or(word);
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

fn parse_safe_mcp_reader_option(program: &str, word: &str) -> (bool, bool) {
    match program {
        "head" | "tail" => {
            if matches!(word, "-n" | "-c" | "--lines" | "--bytes") {
                return (true, true);
            }
            let count = word
                .strip_prefix("-n")
                .or_else(|| word.strip_prefix("-c"))
                .or_else(|| word.strip_prefix("--lines="))
                .or_else(|| word.strip_prefix("--bytes="))
                .or_else(|| word.strip_prefix('-'));
            (count.is_some_and(is_numeric_count), false)
        }
        "wc" => {
            if matches!(word, "--lines" | "--words" | "--bytes" | "--chars") {
                return (true, false);
            }
            let valid = word.strip_prefix('-').is_some_and(|flags| {
                !flags.is_empty()
                    && flags
                        .bytes()
                        .all(|flag| matches!(flag, b'l' | b'w' | b'c' | b'm'))
            });
            (valid, false)
        }
        "cat" => {
            if word == "--number" {
                return (true, false);
            }
            let valid = word.strip_prefix('-').is_some_and(|flags| {
                !flags.is_empty() && flags.bytes().all(|flag| matches!(flag, b'n' | b'b' | b's'))
            });
            (valid, false)
        }
        _ => (false, false),
    }
}

fn absolute(directory: &str, path: &str) -> String {
    if path.is_empty() {
        directory.to_owned()
    } else {
        format!("{directory}/{path}")
    }
}

/// Words of a read-only command that names at least one step output.
#[derive(Debug, Default)]
pub(super) struct StepQuery {
    outputs: Vec<String>,
    pub(super) other_words: Vec<String>,
}

fn is_written_literally(word: &str, command: &str, args: &[String]) -> bool {
    command.contains(word) || args.iter().any(|arg| arg.contains(word))
}

/// Accepts operands and options that cannot run programs, follow symlinks, or
/// take the files to read from a list.
fn is_read_only_word(word: &str) -> bool {
    if word.starts_with("--") {
        let name = word.split_once('=').map_or(word, |(name, _)| name);
        return name == "--" || READ_ONLY_LONG_OPTIONS.contains(&name);
    }
    // `-L` (rg), `-R` and `-S` (grep) follow symlinks; `-f` (`rg`/`grep` pattern file,
    // `tail` follow), `-F` (`tail` follow by name), and `-z` (`rg` external decompressors)
    // can read other files, stall, or spawn helper programs.
    !word.starts_with('-') || !word.contains(['L', 'R', 'S', 'f', 'F', 'z'])
}

/// Returns the words of every pipeline stage, or `None` for anything other than a
/// plain pipeline (redirections, substitutions, or command lists).
fn command_stages(command: &str, args: &[String]) -> Option<Vec<Vec<String>>> {
    // Runtimes split simple lines at whitespace, so quotes may remain in the arguments.
    // An argument with whitespace or metacharacters can only come from a real argv.
    let may_be_split_line = !args
        .iter()
        .any(|arg| arg.contains(char::is_whitespace) || super::has_shell_metacharacters(arg));
    if args.is_empty() {
        return split_pipeline(command);
    }
    if may_be_split_line {
        return split_pipeline(&format!("{command} {}", args.join(" ")));
    }
    let has_control = args
        .iter()
        .any(|arg| arg == "|" || arg.contains(['<', '>', ';', '&', '`', '$', '\n', '\r']));
    (!has_control).then(|| {
        vec![
            std::iter::once(command.to_owned())
                .chain(args.iter().cloned())
                .collect(),
        ]
    })
}

/// Splits a shell line into pipeline stages, resolving quotes and escapes.
fn split_pipeline(line: &str) -> Option<Vec<Vec<String>>> {
    let mut stages = vec![Vec::new()];
    let mut word: Option<String> = None;
    let mut chars = line.trim().chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => stages.last_mut()?.extend(word.take()),
            '|' => {
                let stage = stages.last_mut()?;
                stage.extend(word.take());
                if stage.is_empty() {
                    return None;
                }
                stages.push(Vec::new());
            }
            '\'' => {
                let word = word.get_or_insert_default();
                loop {
                    match chars.next()? {
                        '\'' => break,
                        quoted => word.push(quoted),
                    }
                }
            }
            '"' => {
                let word = word.get_or_insert_default();
                loop {
                    match chars.next()? {
                        '"' => break,
                        '$' | '`' => return None,
                        '\\' => match chars.next()? {
                            escaped @ ('"' | '\\' | '$' | '`') => word.push(escaped),
                            other => word.extend(['\\', other]),
                        },
                        quoted => word.push(quoted),
                    }
                }
            }
            '\\' => word.get_or_insert_default().push(chars.next()?),
            '<' | '>' | ';' | '&' | '`' | '$' | '(' | ')' | '{' | '}' | '\n' | '\r' => {
                return None;
            }
            plain => word.get_or_insert_default().push(plain),
        }
    }
    stages.last_mut()?.extend(word.take());
    stages
        .iter()
        .all(|stage| !stage.is_empty())
        .then_some(stages)
}
