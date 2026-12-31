//! Importing C2 logs. Each command an operator gave an implant becomes an
//! operation log entry: a Cobalt Strike beacon log, a Sliver audit log or a
//! Mythic task export. The formats accepted are written down in
//! `docs/c2-import.md`; anything else in the file is counted and shown, never
//! guessed at. The input is untrusted text.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

use serde_json::{Map, Value};
use sqlx::SqlitePool;

use super::{AppError, activity, files};
use crate::{
    model::{C2Summary, CurrentUser},
    taxonomy_data::{self, Kind},
};

pub const MAX_C2_BYTES: usize = super::scan::MAX_SCAN_BYTES;
/// Entries one file may hold. A longer log is imported in parts.
const MAX_ENTRIES: usize = 10_000;
/// The operation log's own limit for a command, in bytes.
const MAX_COMMAND: usize = 20_000;
/// Output kept per entry, in bytes. The rest is cut, and the entry says so.
const MAX_OUTPUT: usize = 100_000;
/// Operator, host, user and address, in bytes.
const MAX_FIELD: usize = 200;
const MAX_TECHNIQUES: usize = 20;
/// Unreadable lines quoted in the preview.
const MAX_EXAMPLES: usize = 5;
const EXAMPLE_BYTES: usize = 160;
/// New entries, operators and hosts listed in the preview.
const MAX_LISTED: usize = 50;
/// Stands in for an operator the log does not name.
const NO_OPERATOR: &str = "(not named in the log)";
/// What the note of an imported entry ends with, followed by the identity.
const MARK: &str = "Import id c2:";
const ID_LEN: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tool {
    CobaltStrike,
    Sliver,
    Mythic,
}

impl Tool {
    pub fn from_key(key: &str) -> Result<Self, AppError> {
        match key.trim() {
            "cobalt-strike" => Ok(Self::CobaltStrike),
            "sliver" => Ok(Self::Sliver),
            "mythic" => Ok(Self::Mythic),
            _ => Err(AppError::invalid(
                "Choose the tool: cobalt-strike, sliver or mythic.",
            )),
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::CobaltStrike => "cobalt-strike",
            Self::Sliver => "sliver",
            Self::Mythic => "mythic",
        }
    }

    /// The name, also what the entry's Tool column holds.
    fn label(self) -> &'static str {
        match self {
            Self::CobaltStrike => "Cobalt Strike",
            Self::Sliver => "Sliver",
            Self::Mythic => "Mythic",
        }
    }

    fn file(self) -> &'static str {
        match self {
            Self::CobaltStrike => "beacon log",
            Self::Sliver => "audit log",
            Self::Mythic => "task export",
        }
    }
}

/// At most `max` bytes, cut between characters.
fn clip(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// One line of text for a short field: no control characters, clipped.
fn field(s: &str) -> String {
    let clean: String = s
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_FIELD)
        .collect();
    clip(&clean, MAX_FIELD).to_owned()
}

/// Output gathered up to [`MAX_OUTPUT`] bytes; the rest is only counted.
#[derive(Debug, Default)]
struct Capped {
    text: String,
    total: usize,
}

impl Capped {
    fn push(&mut self, s: &str) {
        self.total = self.total.saturating_add(s.len());
        let room = MAX_OUTPUT.saturating_sub(self.text.len());
        self.text.push_str(clip(s, room));
    }

    fn line(&mut self, s: &str) {
        self.push(s);
        self.push("\n");
    }

    fn finish(self) -> String {
        if self.total > self.text.len() {
            let kept = self.text.len();
            format!(
                "{}\n[Cut by the import: the log holds {} bytes here, the first {kept} are kept.]",
                self.text.trim_end(),
                self.total
            )
        } else {
            self.text.trim_end().to_owned()
        }
    }
}

/// One command given to an implant, as the log has it.
#[derive(Debug, Default)]
struct Entry {
    /// UTC, `YYYY-MM-DDTHH:MM:SSZ`.
    at: String,
    operator: String,
    source: String,
    destination: String,
    user_context: String,
    command: String,
    output: Capped,
    /// Technique ids as the log names them.
    techniques: Vec<String>,
    /// What tells this implant from the others, for the identity.
    implant: String,
    host: String,
    /// More about the implant, for the note.
    detail: String,
}

#[derive(Debug, Default)]
struct Parsed {
    entries: Vec<Entry>,
    unreadable: usize,
    examples: Vec<String>,
    /// Read, but not a command to an implant.
    ignored: usize,
}

impl Parsed {
    fn bad(&mut self, what: &str, number: usize, text: &str) {
        self.unreadable += 1;
        if self.examples.len() < MAX_EXAMPLES {
            let shown: String = clip(text, EXAMPLE_BYTES)
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            let more = if text.len() > EXAMPLE_BYTES {
                "…"
            } else {
                ""
            };
            self.examples
                .push(format!("{what} {number}: {shown}{more}"));
        }
    }
}

// Times ------------------------------------------------------------------------

fn leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn valid_date(year: i64, month: u32, day: u32) -> bool {
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap(year) => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

/// Days since 1970-01-01 (proleptic Gregorian).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// A wall-clock time `offset` seconds ahead of UTC, as UTC.
fn utc(date: (i64, u32, u32), time: (u32, u32, u32), offset: i64) -> Option<String> {
    let (year, month, day) = date;
    let (hour, minute, second) = time;
    // A leap second is written as :60; the operation log has no such second.
    if !(1970..=9999).contains(&year)
        || !valid_date(year, month, day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let second = second.min(59);
    let total = days_from_civil(year, month, day) * 86_400
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second)
        - offset;
    let (y, mo, d) = civil_from_days(total.div_euclid(86_400));
    let rest = total.rem_euclid(86_400);
    (1970..=9999).contains(&y).then(|| {
        format!(
            "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
            rest / 3_600,
            rest % 3_600 / 60,
            rest % 60
        )
    })
}

/// The number written in exactly these ASCII digits.
fn digits(s: &[u8]) -> Option<u32> {
    if s.is_empty() || s.len() > 4 || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

/// `YYYY-MM-DDTHH:MM:SS`, then an optional fraction, then `Z`, an offset
/// (`+02:00`, `+0200`, `+02`) or nothing. With no offset the time is taken
/// as UTC.
fn iso_time(text: &str) -> Option<String> {
    let b = text.trim().as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let date = (
        i64::from(digits(&b[0..4])?),
        digits(&b[5..7])?,
        digits(&b[8..10])?,
    );
    let time = (
        digits(&b[11..13])?,
        digits(&b[14..16])?,
        digits(&b[17..19])?,
    );
    let mut rest = &b[19..];
    if let [b'.', tail @ ..] = rest {
        let n = tail.iter().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 {
            return None;
        }
        rest = &tail[n..];
    }
    let offset = match rest {
        [] | [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), tail @ ..] => {
            let (h, m) = match tail.len() {
                2 => (digits(tail)?, 0),
                4 => (digits(&tail[..2])?, digits(&tail[2..])?),
                5 if tail[2] == b':' => (digits(&tail[..2])?, digits(&tail[3..])?),
                _ => return None,
            };
            if h > 23 || m > 59 {
                return None;
            }
            let seconds = i64::from(h) * 3_600 + i64::from(m) * 60;
            if *sign == b'-' { -seconds } else { seconds }
        }
        _ => return None,
    };
    utc(date, time, offset)
}

// Cobalt Strike ------------------------------------------------------------------

/// The start of a beacon log line: `MM/DD HH:MM:SS ZONE`, then the rest.
struct Stamp<'a> {
    month: u32,
    day: u32,
    time: (u32, u32, u32),
    zone: &'a str,
    rest: &'a str,
}

fn stamp(line: &str) -> Option<Stamp<'_>> {
    let b = line.as_bytes();
    if b.len() < 16
        || b[2] != b'/'
        || b[5] != b' '
        || b[8] != b':'
        || b[11] != b':'
        || b[14] != b' '
    {
        return None;
    }
    let month = digits(&b[0..2])?;
    let day = digits(&b[3..5])?;
    let time = (digits(&b[6..8])?, digits(&b[9..11])?, digits(&b[12..14])?);
    // Everything so far is ASCII, so byte 15 starts a character.
    let tail = &line[15..];
    let end = tail.find([' ', '\t']).unwrap_or(tail.len());
    let zone = &tail[..end];
    if zone.is_empty() || zone.len() > 6 || !zone.bytes().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    Some(Stamp {
        month,
        day,
        time,
        zone,
        rest: tail[end..].trim_start_matches([' ', '\t']),
    })
}

/// The beacon a log belongs to, from its `[metadata]` line.
#[derive(Debug, Default, Clone)]
struct Beacon {
    internal: String,
    computer: String,
    user: String,
    pid: String,
    process: String,
}

/// `external <- internal; computer: X; user: Y; process: P; pid: N; ...`
fn metadata(rest: &str) -> Option<Beacon> {
    let mut parts = rest.split(';');
    let mut link = parts.next()?.split_whitespace();
    let (_, arrow, internal) = (link.next()?, link.next()?, link.next()?);
    if !matches!(arrow, "<-" | "->") || link.next().is_some() {
        return None;
    }
    let mut beacon = Beacon {
        internal: field(internal),
        ..Beacon::default()
    };
    for part in parts {
        let Some((key, value)) = part.split_once(':') else {
            continue;
        };
        let value = field(value);
        match key.trim() {
            "computer" => beacon.computer = value,
            "user" => beacon.user = value,
            "pid" => beacon.pid = value,
            "process" => beacon.process = value,
            _ => {}
        }
    }
    Some(beacon)
}

impl Beacon {
    fn entry(&self, at: String, operator: &str, command: &str) -> Entry {
        // An address when the log gives one, so the entry finds its asset.
        let destination = if self.internal.parse::<IpAddr>().is_ok() {
            self.internal.clone()
        } else {
            self.computer.clone()
        };
        let mut detail = Vec::new();
        if !self.process.is_empty() {
            detail.push(format!("process {}", self.process));
        }
        if !self.pid.is_empty() {
            detail.push(format!("pid {}", self.pid));
        }
        Entry {
            at,
            operator: field(operator),
            destination,
            user_context: self.user.clone(),
            command: command.trim().to_owned(),
            implant: format!("{}|{}|{}", self.internal, self.computer, self.pid),
            host: self.computer.clone(),
            detail: detail.join(", "),
            ..Entry::default()
        }
    }
}

/// `<T1059, T1106> Tasked beacon to ...`: the ids, then the text.
fn task(rest: &str) -> (Vec<String>, &str) {
    let Some(inner) = rest.strip_prefix('<') else {
        return (Vec::new(), rest);
    };
    let Some((ids, text)) = inner.split_once('>') else {
        return (Vec::new(), rest);
    };
    let ids = ids
        .split(',')
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(|id| clip(id, 40).to_owned())
        .collect();
    (ids, text.trim_start())
}

fn cobalt_strike(text: &str, year: i32) -> Result<Parsed, AppError> {
    let mut parsed = Parsed::default();
    let mut beacon = Beacon::default();
    // The entry the lines that follow belong to.
    let mut current: Option<usize> = None;
    // Inside an [output] or [error] block, whose lines carry no time.
    let mut block = false;
    for (index, raw) in text.split('\n').enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let Some(s) = stamp(line) else {
            if block {
                match current {
                    Some(i) => parsed.entries[i].output.line(line),
                    None => parsed.ignored += usize::from(!line.trim().is_empty()),
                }
            } else if !line.trim().is_empty() {
                parsed.bad("line", index + 1, line);
            }
            continue;
        };
        if !matches!(s.zone, "UTC" | "GMT") {
            return Err(AppError::invalid(format!(
                "This log's times are in {}. Only a team server that logs in UTC can be imported, \
                 because a zone's short name does not say which offset it is.",
                s.zone
            )));
        }
        block = false;
        let at = utc((i64::from(year), s.month, s.day), s.time, 0);
        let tagged = s
            .rest
            .strip_prefix('[')
            .and_then(|r| r.split_once(']'))
            .map(|(tag, rest)| (tag, rest.strip_prefix(' ').unwrap_or(rest)));
        let (Some(at), Some((tag, rest))) = (at, tagged) else {
            parsed.bad("line", index + 1, line);
            continue;
        };
        match tag {
            "metadata" => match metadata(rest) {
                Some(found) => beacon = found,
                None => parsed.bad("line", index + 1, line),
            },
            "input" => {
                let (operator, command) = rest
                    .strip_prefix('<')
                    .and_then(|r| r.split_once('>'))
                    .unwrap_or(("", rest));
                if command.trim().is_empty() {
                    parsed.bad("line", index + 1, line);
                    continue;
                }
                parsed.entries.push(beacon.entry(at, operator, command));
                current = Some(parsed.entries.len() - 1);
            }
            "task" => {
                let (ids, said) = task(rest);
                let i = match current {
                    Some(i) => i,
                    // A task nobody typed a command for, from a menu or a script.
                    None => {
                        if said.trim().is_empty() {
                            parsed.bad("line", index + 1, line);
                            continue;
                        }
                        parsed.entries.push(beacon.entry(at, "", said));
                        current = Some(parsed.entries.len() - 1);
                        parsed.entries.len() - 1
                    }
                };
                let entry = &mut parsed.entries[i];
                for id in ids {
                    if entry.techniques.len() < MAX_TECHNIQUES && !entry.techniques.contains(&id) {
                        entry.techniques.push(id);
                    }
                }
                entry.output.line(line);
            }
            "output" | "error" | "indicator" => {
                block = tag != "indicator";
                match current {
                    Some(i) => parsed.entries[i].output.line(line),
                    None => parsed.ignored += 1,
                }
            }
            "checkin" => parsed.ignored += 1,
            _ => parsed.bad("line", index + 1, line),
        }
    }
    Ok(parsed)
}

// Sliver -----------------------------------------------------------------------

fn object(text: &str) -> Option<Map<String, Value>> {
    match serde_json::from_str(text).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

fn string<'a>(map: &'a Map<String, Value>, key: &str) -> &'a str {
    map.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// `192.0.2.7:51234` or `[2001:db8::7]:51234` without the port.
fn without_port(address: &str) -> &str {
    let address = address.trim();
    match address.rsplit_once(':') {
        Some((host, port))
            if !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && (!host.contains(':') || (host.starts_with('[') && host.ends_with(']'))) =>
        {
            host.trim_start_matches('[').trim_end_matches(']')
        }
        _ => address,
    }
}

/// One line of `audit.json`: `Ok(None)` is a record that is not a command to
/// an implant, `Err` a line that is not an audit record.
fn sliver_record(line: &str) -> Result<Option<Entry>, ()> {
    let outer = object(line).ok_or(())?;
    let at = iso_time(string(&outer, "time")).ok_or(())?;
    let message = object(string(&outer, "msg")).ok_or(())?;
    let method = string(&message, "method");
    let name = method.rsplit('/').next().unwrap_or_default();
    if name.is_empty() {
        return Err(());
    }
    let mut request = object(string(&message, "request")).ok_or(())?;
    // The envelope every call to an implant carries.
    let envelope = match request.remove("Request") {
        Some(Value::Object(map)) => map,
        _ => return Ok(None),
    };
    let (kind, id) = match (
        string(&envelope, "SessionID"),
        string(&envelope, "BeaconID"),
    ) {
        ("", "") => return Ok(None),
        ("", beacon) => ("beacon", beacon),
        (session, _) => ("session", session),
    };
    // The implant as the server knew it then; absent once it is gone.
    let implant = object(string(&message, kind)).unwrap_or_default();
    let mut command = name.to_owned();
    if !request.is_empty() {
        command.push(' ');
        command.push_str(&Value::Object(request).to_string());
    }
    let mut detail = vec![format!("{kind} {}", field(id))];
    let implant_name = field(string(&implant, "Name"));
    if !implant_name.is_empty() {
        detail.push(format!("implant {implant_name}"));
    }
    let remote = field(string(&implant, "RemoteAddress"));
    if !remote.is_empty() {
        detail.push(format!("seen from {remote}"));
    }
    let host = field(string(&implant, "Hostname"));
    Ok(Some(Entry {
        at,
        operator: field(string(&message, "user")),
        source: field(without_port(string(&message, "remote_ip"))),
        destination: host.clone(),
        user_context: field(string(&implant, "Username")),
        command,
        implant: field(id),
        host,
        detail: detail.join(", "),
        ..Entry::default()
    }))
}

fn sliver(text: &str) -> Parsed {
    let mut parsed = Parsed::default();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match sliver_record(line) {
            Ok(Some(entry)) => parsed.entries.push(entry),
            Ok(None) => parsed.ignored += 1,
            Err(()) => parsed.bad("line", index + 1, line),
        }
    }
    parsed
}

// Mythic -----------------------------------------------------------------------

/// The tasks of an export: a bare list, `{"task": [...]}` or the GraphQL
/// answer `{"data": {"task": [...]}}`.
fn mythic_tasks(document: Value) -> Option<Vec<Value>> {
    let list = match document {
        Value::Array(list) => {
            // A list of anything else is not a task export.
            list.first()?.get("command_name")?;
            list
        }
        Value::Object(mut map) => {
            let mut inner = match map.remove("data") {
                Some(Value::Object(data)) => data,
                _ => map,
            };
            match inner.remove("task") {
                Some(Value::Array(list)) => list,
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(list)
}

/// A number, as text. Mythic's ids are integers.
fn number(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key).and_then(Value::as_i64).map(|n| n.to_string())
}

/// Mythic 3 keeps a callback's addresses as a JSON list in a string; older
/// versions keep one address.
fn first_address(ip: &str) -> String {
    let ip = ip.trim();
    if ip.starts_with('[') {
        let list: Vec<Value> = serde_json::from_str(ip).unwrap_or_default();
        return list
            .iter()
            .filter_map(Value::as_str)
            .map(field)
            .find(|a| !a.is_empty())
            .unwrap_or_default();
    }
    field(ip)
}

fn mythic_task(task: &Value) -> Result<Entry, &'static str> {
    let task = task.as_object().ok_or("not an object")?;
    let id = number(task, "display_id")
        .or_else(|| number(task, "id"))
        .ok_or("no display_id or id")?;
    let name = string(task, "command_name").trim();
    if name.is_empty() {
        return Err("no command_name");
    }
    let at = [
        "status_timestamp_preprocessing",
        "status_timestamp_submitted",
        "timestamp",
    ]
    .iter()
    .map(|key| string(task, key))
    .find(|v| !v.is_empty())
    .ok_or("no time")?;
    let at = iso_time(at).ok_or("a time that could not be read")?;
    let params = ["display_params", "original_params", "params"]
        .iter()
        .map(|key| string(task, key).trim())
        .find(|v| !v.is_empty())
        .unwrap_or_default();
    let command = if params.is_empty() {
        name.to_owned()
    } else {
        format!("{name} {params}")
    };
    let empty = Map::new();
    let operator = task.get("operator").and_then(Value::as_object);
    let callback = task
        .get("callback")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let callback_id = number(callback, "display_id")
        .or_else(|| number(callback, "id"))
        .or_else(|| number(task, "callback_id"))
        .unwrap_or_default();
    let host = field(string(callback, "host"));
    let address = first_address(string(callback, "ip"));
    let mut techniques = Vec::new();
    for tagged in task
        .get("attacktasks")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let id = tagged
            .get("attack")
            .and_then(|a| a.get("t_num"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        let id = clip(id, 40).to_owned();
        if !id.is_empty() && techniques.len() < MAX_TECHNIQUES && !techniques.contains(&id) {
            techniques.push(id);
        }
    }
    let mut output = Capped::default();
    for response in task
        .get("responses")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        if let Some(text) = response.get("response_text").and_then(Value::as_str) {
            output.push(text);
        }
    }
    let mut detail = vec![format!("task {id}")];
    if !callback_id.is_empty() {
        detail.push(format!("callback {callback_id}"));
    }
    Ok(Entry {
        at,
        operator: field(operator.map_or("", |o| string(o, "username"))),
        destination: if address.parse::<IpAddr>().is_ok() {
            address
        } else {
            host.clone()
        },
        user_context: field(string(callback, "user")),
        command,
        output,
        techniques,
        implant: format!("callback {callback_id}"),
        host,
        detail: detail.join(", "),
        ..Entry::default()
    })
}

fn mythic(tasks: &[Value]) -> Parsed {
    let mut parsed = Parsed::default();
    for (index, task) in tasks.iter().enumerate() {
        match mythic_task(task) {
            Ok(entry) => parsed.entries.push(entry),
            Err(why) => parsed.bad("task", index + 1, why),
        }
    }
    parsed
}

// Reading a file ---------------------------------------------------------------

/// What a file is, told from its first lines.
enum Sniffed {
    CobaltStrike,
    Sliver,
    Mythic(Vec<Value>),
}

impl Sniffed {
    fn tool(&self) -> Tool {
        match self {
            Self::CobaltStrike => Tool::CobaltStrike,
            Self::Sliver => Tool::Sliver,
            Self::Mythic(_) => Tool::Mythic,
        }
    }
}

fn sniff(text: &str) -> Option<Sniffed> {
    let mut first = text.lines().filter(|l| !l.trim().is_empty()).take(20);
    if text.starts_with(['{', '[']) {
        let sliver = first.any(|line| {
            object(line).is_some_and(|o| {
                o.get("msg").is_some_and(Value::is_string)
                    && o.get("time").is_some_and(Value::is_string)
            })
        });
        if sliver {
            return Some(Sniffed::Sliver);
        }
        return mythic_tasks(serde_json::from_str(text).ok()?).map(Sniffed::Mythic);
    }
    first
        .any(|line| stamp(line).is_some_and(|s| s.rest.starts_with('[')))
        .then_some(Sniffed::CobaltStrike)
}

fn parse(tool: Tool, text: &str, year: i32) -> Result<Parsed, AppError> {
    let text = text.trim_start_matches('\u{feff}').trim_start();
    let sniffed = sniff(text).ok_or_else(|| {
        AppError::invalid(format!(
            "This is not a {} {}. The formats that can be imported are in docs/c2-import.md.",
            tool.label(),
            tool.file()
        ))
    })?;
    let found = sniffed.tool();
    if found != tool {
        return Err(AppError::invalid(format!(
            "This looks like a {} {}, not a {} {}. Choose {} and try again.",
            found.label(),
            found.file(),
            tool.label(),
            tool.file(),
            found.label()
        )));
    }
    let mut parsed = match sniffed {
        Sniffed::CobaltStrike => cobalt_strike(text, year)?,
        Sniffed::Sliver => sliver(text),
        Sniffed::Mythic(tasks) => mythic(&tasks),
    };
    if parsed.entries.len() > MAX_ENTRIES {
        return Err(AppError::invalid(format!(
            "More than {MAX_ENTRIES} commands in one file. Split the log and import the parts."
        )));
    }
    for entry in &mut parsed.entries {
        if entry.operator.is_empty() {
            entry.operator = NO_OPERATOR.to_owned();
        }
    }
    Ok(parsed)
}

// Storing ----------------------------------------------------------------------

/// What makes two imported entries the same one: the tool, the time, the
/// operator, the implant and the command, and which of several such entries
/// in the file it is. The file's name and the output are not part of it, so a
/// renamed file or a longer copy of the same log adds nothing twice.
fn identities(tool: Tool, entries: &[Entry]) -> Vec<String> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    entries
        .iter()
        .map(|e| {
            let key = [
                tool.key(),
                &e.at,
                &e.operator,
                &e.implant,
                clip(&e.command, MAX_COMMAND),
            ]
            .join("\u{1f}");
            let nth = seen.entry(key.clone()).or_default();
            *nth += 1;
            let digest = files::sha256_hex(format!("{key}\u{1f}{nth}").as_bytes());
            digest[..ID_LEN].to_owned()
        })
        .collect()
}

/// The identities of the imported entries already on the engagement.
fn known(notes: Vec<(String,)>) -> HashSet<String> {
    notes
        .iter()
        .filter_map(|(note,)| {
            let id = note.rsplit_once(MARK)?.1.get(..ID_LEN)?;
            id.bytes()
                .all(|b| b.is_ascii_hexdigit())
                .then(|| id.to_owned())
        })
        .collect()
}

/// The technique ids the bundled list knows, and the ones it does not.
fn techniques(named: &[String]) -> (Vec<String>, Vec<String>) {
    let (mut listed, mut other) = (Vec::new(), Vec::new());
    for raw in named {
        match taxonomy_data::canonical(Kind::Attack, raw)
            .filter(|id| taxonomy_data::find(Kind::Attack, id).is_some())
        {
            Some(id) if !listed.contains(&id) => listed.push(id),
            Some(_) => {}
            None => other.push(field(raw)),
        }
    }
    (listed, other)
}

/// A file to import, as the caller received it.
pub struct Upload<'a> {
    /// `cobalt-strike`, `sliver` or `mythic`.
    pub tool: &'a str,
    /// Shown in each entry's note. Never used as a path.
    pub file_name: &'a str,
    pub content: &'a [u8],
    /// The year of a Cobalt Strike log, whose lines carry none. Without it
    /// the year the engagement starts in is used.
    pub year: Option<i32>,
}

/// Reads the file and, with `apply`, adds the commands that are not on the
/// engagement yet. Entries already there are never changed or removed.
/// The caller must already have authorized the user to contribute.
pub async fn import(
    pool: &SqlitePool,
    engagement_id: i64,
    user: &CurrentUser,
    upload: Upload<'_>,
    apply: bool,
) -> Result<C2Summary, AppError> {
    if upload.content.len() > MAX_C2_BYTES {
        return Err(AppError::invalid("The log file is larger than 20 MB."));
    }
    let tool = Tool::from_key(upload.tool)?;
    let year = match (tool, upload.year) {
        (Tool::CobaltStrike, Some(year)) if (2000..=2100).contains(&year) => Some(year),
        (Tool::CobaltStrike, Some(_)) => {
            return Err(AppError::invalid(
                "Give the year of the log in four digits.",
            ));
        }
        (Tool::CobaltStrike, None) => {
            let (starts_on,): (String,) =
                sqlx::query_as("SELECT starts_on FROM engagements WHERE id = ?")
                    .bind(engagement_id)
                    .fetch_one(pool)
                    .await?;
            let year = starts_on.get(..4).and_then(|y| y.parse().ok());
            Some(year.ok_or_else(|| {
                AppError::invalid("Cobalt Strike log lines carry no year. Give the year.")
            })?)
        }
        _ => None,
    };
    // Bytes that are not UTF-8 become U+FFFD; nothing is rejected for them.
    let text = String::from_utf8_lossy(upload.content);
    let parsed = parse(tool, &text, year.unwrap_or_default())?;
    let ids = identities(tool, &parsed.entries);
    let file = files::display_name(upload.file_name);
    let digest = files::sha256_hex(upload.content);

    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let mut have = known(
        sqlx::query_as(
            "SELECT note FROM oplog_entries WHERE engagement_id = ? AND instr(note, ?) > 0",
        )
        .bind(engagement_id)
        .bind(MARK)
        .fetch_all(&mut *tx)
        .await?,
    );

    let mut summary = C2Summary {
        tool: tool.label().to_owned(),
        file: file.clone(),
        new: 0,
        skipped: 0,
        first: String::new(),
        last: String::new(),
        operators: Vec::new(),
        hosts: Vec::new(),
        unreadable: parsed.unreadable,
        examples: parsed.examples,
        ignored: parsed.ignored,
        sample: Vec::new(),
        year,
        applied: apply,
    };
    for (entry, id) in parsed.entries.into_iter().zip(ids) {
        if summary.first.is_empty() || entry.at < summary.first {
            summary.first.clone_from(&entry.at);
        }
        if entry.at > summary.last {
            summary.last.clone_from(&entry.at);
        }
        let place = if entry.host.is_empty() {
            &entry.destination
        } else {
            &entry.host
        };
        for (list, value) in [
            (&mut summary.operators, &entry.operator),
            (&mut summary.hosts, place),
        ] {
            if !value.is_empty() && list.len() < MAX_LISTED && !list.contains(value) {
                list.push(value.clone());
            }
        }
        if !have.insert(id.clone()) {
            summary.skipped += 1;
            continue;
        }
        summary.new += 1;
        if summary.sample.len() < MAX_LISTED {
            summary.sample.push(format!(
                "{} · {} · {} · {}",
                entry.at,
                entry.operator,
                if place.is_empty() {
                    "unknown host"
                } else {
                    place
                },
                clip(entry.command.lines().next().unwrap_or_default(), 120)
            ));
        }
        if !apply {
            continue;
        }
        let (listed, other) = techniques(&entry.techniques);
        let mut note = format!(
            "Imported from {} {} {file} by {}.",
            tool.label(),
            tool.file(),
            field(&user.display_name)
        );
        if !entry.host.is_empty() {
            note.push_str(&format!(" Host {}.", entry.host));
        }
        if !entry.detail.is_empty() {
            note.push_str(&format!(" {}.", clip(&entry.detail, 600)));
        }
        if !other.is_empty() {
            note.push_str(&format!(
                " The log names {}, not in the bundled ATT&CK list.",
                other.join(", ")
            ));
        }
        if entry.command.len() > MAX_COMMAND {
            note.push_str(&format!(
                " The command is cut: the log holds {} bytes of it.",
                entry.command.len()
            ));
        }
        note.push_str(&format!(" {MARK}{id}."));
        let (row,): (i64,) = sqlx::query_as(
            "INSERT INTO oplog_entries (engagement_id, at, operator_id, operator, source,
                 destination, user_context, tool, command, output, note)
             VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(engagement_id)
        .bind(&entry.at)
        .bind(&entry.operator)
        .bind(&entry.source)
        .bind(&entry.destination)
        .bind(&entry.user_context)
        .bind(tool.label())
        .bind(clip(&entry.command, MAX_COMMAND))
        .bind(entry.output.finish())
        .bind(note)
        .fetch_one(&mut *tx)
        .await?;
        for technique in listed {
            sqlx::query(
                "INSERT OR IGNORE INTO oplog_techniques (oplog_id, technique) VALUES (?, ?)",
            )
            .bind(row)
            .bind(technique)
            .execute(&mut *tx)
            .await?;
        }
    }
    if apply && summary.new > 0 {
        activity::append(
            &mut tx,
            engagement_id,
            Some(user.id),
            &user.display_name,
            "import.applied",
            &format!(
                "Imported {} operation log entries from {} {} {file}, sha256 {digest}",
                summary.new,
                tool.label(),
                tool.file()
            ),
        )
        .await?;
        tx.commit().await?;
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    // Synthetic samples written from the formats' layout, not tool output.
    const BEACON: &str = "\
02/11 14:23:45 UTC [metadata] 198.51.100.20 <- 192.0.2.15; computer: WS01; user: jdoe; process: rundll32.exe; pid: 4321; os: Windows; version: 10.0; build: 19045; beacon arch: x64 (x64)
02/11 14:24:01 UTC [input] <neo> shell whoami
02/11 14:24:01 UTC [task] <T1059> Tasked beacon to run: whoami
02/11 14:24:05 UTC [checkin] host called home, sent: 37 bytes
02/11 14:24:05 UTC [output]
received output:
example\\jdoe

02/11 14:30:10 UTC [input] <trinity> screenshot
02/11 14:30:10 UTC [task] <T1113, T9999> Tasked beacon to take screenshot
02/11 14:31:00 UTC [error] could not open process 99: 5
";

    /// One line of a Sliver `audit.json`, built the way the server nests it.
    fn audit(time: &str, method: &str, request: Value, session: Option<Value>) -> String {
        let mut message = json!({
            "request": request.to_string(),
            "method": format!("/rpcpb.SliverRPC/{method}"),
            "remote_ip": "203.0.113.9:51234",
            "user": "morpheus",
        });
        if let Some(session) = session {
            message["session"] = Value::String(session.to_string());
        }
        json!({ "level": "info", "msg": message.to_string(), "time": time }).to_string()
    }

    fn sliver_log() -> String {
        let session = json!({
            "ID": "5d1c", "Name": "QUIET_FERN", "Hostname": "db01", "Username": "EXAMPLE\\svc_sql",
            "RemoteAddress": "198.51.100.44:49823", "PID": 912
        });
        [
            audit("2026-02-11T15:00:00+01:00", "GetSessions", json!({}), None),
            audit(
                "2026-02-11T15:00:05+01:00",
                "Execute",
                json!({ "Path": "whoami", "Args": ["/all"], "Request": { "SessionID": "5d1c", "Timeout": 60 } }),
                Some(session),
            ),
            audit(
                "2026-02-11T15:01:00+01:00",
                "Ls",
                json!({ "Path": "C:\\Temp", "Request": { "SessionID": "gone" } }),
                None,
            ),
            "not json at all".to_owned(),
        ]
        .join("\n")
    }

    const MYTHIC: &str = r#"{"data":{"task":[
      {"id":41,"display_id":7,"command_name":"shell","display_params":"whoami /priv",
       "original_params":"{\"command\":\"whoami /priv\"}","params":"x",
       "status_timestamp_preprocessing":"2026-02-11T16:02:11.123456","timestamp":"2026-02-11T16:02:20",
       "operator":{"username":"switch"},
       "callback":{"id":3,"display_id":2,"host":"APP02","user":"webadmin","ip":"[\"192.0.2.77\",\"fe80::1\"]","domain":"EXAMPLE"},
       "attacktasks":[{"attack":{"t_num":"T1059","name":"x"}},{"attack":{"t_num":"T1033"}}],
       "responses":[{"response_text":"SeDebugPrivilege "},{"response_text":"Enabled"},{"response":"aGk="}]},
      {"id":42,"command_name":"ls","timestamp":"2026-02-11T16:03:00Z"},
      {"id":43,"command_name":"","timestamp":"2026-02-11T16:04:00Z"},
      {"command_name":"ps","timestamp":"2026-02-11T16:04:00Z"},
      {"id":44,"command_name":"ps","timestamp":"yesterday"},
      "text"
    ]}}"#;

    /// The samples in the document are read the way the document says.
    #[test]
    fn the_documented_samples_are_read() {
        const DOC: &str = include_str!("../../../../docs/c2-import.md");
        // The first fenced block that opens with `fence` under a heading.
        let sample = |heading: &str, fence: &str| {
            let section = DOC.split_once(heading).expect(heading).1;
            let block = section.split_once(fence).expect(fence).1;
            block
                .split_once("\n```")
                .expect("closing fence")
                .0
                .trim_start()
                .to_owned()
        };
        for (tool, heading, fence, entries, ignored) in [
            (Tool::CobaltStrike, "\n## Cobalt Strike\n", "```\n", 2, 1),
            (Tool::Sliver, "\n## Sliver\n", "```\n", 1, 0),
            (Tool::Mythic, "\n## Mythic\n", "```json\n", 1, 0),
        ] {
            let parsed = parse(tool, &sample(heading, fence), 2026).unwrap();
            assert_eq!(parsed.entries.len(), entries, "{tool:?}");
            assert_eq!(
                (parsed.unreadable, parsed.ignored),
                (0, ignored),
                "{tool:?}"
            );
            let first = &parsed.entries[0];
            assert!(
                !first.operator.is_empty() && first.operator != NO_OPERATOR,
                "{tool:?}"
            );
            assert!(
                !first.destination.is_empty() && !first.user_context.is_empty(),
                "{tool:?}"
            );
        }
    }

    #[test]
    fn times_become_utc() {
        for (text, want) in [
            ("2026-02-11T16:02:11", "2026-02-11T16:02:11Z"),
            ("2026-02-11 16:02:11.123456Z", "2026-02-11T16:02:11Z"),
            ("2026-02-11T15:00:05+01:00", "2026-02-11T14:00:05Z"),
            ("2026-01-01T00:30:00+0200", "2025-12-31T22:30:00Z"),
            ("2024-02-29T23:59:59-08", "2024-03-01T07:59:59Z"),
            ("2026-12-31T23:59:60Z", "2026-12-31T23:59:59Z"),
        ] {
            assert_eq!(iso_time(text).as_deref(), Some(want), "{text}");
        }
        for bad in [
            "",
            "2026-02-11",
            "2026-02-30T10:00:00Z",
            "2025-02-29T10:00:00Z",
            "2026-13-01T10:00:00Z",
            "2026-02-11T24:00:00Z",
            "2026-02-11T10:00:00+25:00",
            "2026-02-11T10:00:00.Z",
            "2026-02-11T10:00:00 UTC",
            "１２３４-02-11T10:00:00Z",
        ] {
            assert_eq!(iso_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn reads_a_cobalt_strike_beacon_log() {
        let log = format!(
            "{BEACON}02/11 14:32:00 UTC [strange] something\nloose words\n02/30 10:00:00 UTC [input] <neo> pwd\n"
        );
        let parsed = parse(Tool::CobaltStrike, &log, 2026).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.ignored, 1, "the check-in");
        // An unknown tag, a line with no time outside any output, a day that
        // does not exist.
        assert_eq!(parsed.unreadable, 3, "{:?}", parsed.examples);
        assert!(parsed.examples[0].starts_with("line 12: 02/11 14:32:00 UTC [strange]"));

        let first = &parsed.entries[0];
        assert_eq!(first.at, "2026-02-11T14:24:01Z");
        assert_eq!(first.operator, "neo");
        assert_eq!(first.command, "shell whoami");
        assert_eq!(first.destination, "192.0.2.15");
        assert_eq!(first.user_context, "jdoe");
        assert_eq!(first.host, "WS01");
        assert_eq!(first.detail, "process rundll32.exe, pid 4321");
        assert_eq!(first.techniques, ["T1059"]);
        let output = &first.output.text;
        assert!(output.contains("Tasked beacon to run: whoami"), "{output}");
        assert!(
            output.contains("received output:\nexample\\jdoe"),
            "{output}"
        );
        assert!(!output.contains("checkin"), "{output}");

        let second = &parsed.entries[1];
        assert_eq!(second.operator, "trinity");
        assert_eq!(second.techniques, ["T1113", "T9999"]);
        assert!(
            second
                .output
                .text
                .contains("[error] could not open process 99")
        );
        assert_eq!(
            techniques(&second.techniques),
            (vec!["T1113".to_owned()], vec!["T9999".to_owned()])
        );
    }

    #[test]
    fn cobalt_strike_tasks_without_a_typed_command_and_other_zones() {
        let log = "\
03/01 09:00:00 UTC [output]
orphan
03/01 09:00:01 UTC\t[task] <T1113> Tasked beacon to take screenshot
03/01 09:00:02 UTC [input] sleep 5
";
        let parsed = parse(Tool::CobaltStrike, log, 2026).unwrap();
        assert_eq!(parsed.ignored, 2, "output before any command");
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(
            parsed.entries[0].command,
            "Tasked beacon to take screenshot"
        );
        assert_eq!(parsed.entries[0].operator, NO_OPERATOR);
        assert_eq!(parsed.entries[0].destination, "", "no metadata line");
        assert_eq!(parsed.entries[1].command, "sleep 5");

        let est = "03/01 09:00:02 EST [input] <neo> sleep 5\n";
        let refused = parse(Tool::CobaltStrike, est, 2026)
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("EST") && refused.contains("UTC"),
            "{refused}"
        );
        // 29 February exists only in the right year.
        let leap = "02/29 09:00:02 UTC [input] <neo> sleep 5\n";
        assert_eq!(
            parse(Tool::CobaltStrike, leap, 2024).unwrap().entries.len(),
            1
        );
        assert_eq!(parse(Tool::CobaltStrike, leap, 2026).unwrap().unreadable, 1);
    }

    #[test]
    fn reads_a_sliver_audit_log() {
        let parsed = parse(Tool::Sliver, &sliver_log(), 0).unwrap();
        assert_eq!(parsed.ignored, 1, "a call that reaches no implant");
        assert_eq!(parsed.unreadable, 1);
        assert_eq!(parsed.examples, ["line 4: not json at all"]);
        assert_eq!(parsed.entries.len(), 2);

        let first = &parsed.entries[0];
        assert_eq!(first.at, "2026-02-11T14:00:05Z");
        assert_eq!(first.operator, "morpheus");
        assert_eq!(first.source, "203.0.113.9");
        assert_eq!(first.destination, "db01");
        assert_eq!(first.user_context, "EXAMPLE\\svc_sql");
        assert_eq!(
            first.command,
            r#"Execute {"Args":["/all"],"Path":"whoami"}"#
        );
        assert_eq!(first.implant, "5d1c");
        assert_eq!(
            first.detail,
            "session 5d1c, implant QUIET_FERN, seen from 198.51.100.44:49823"
        );
        assert!(first.techniques.is_empty() && first.output.text.is_empty());

        // The implant was gone when the call was logged: the id is all there is.
        let second = &parsed.entries[1];
        assert_eq!(second.destination, "");
        assert_eq!(second.detail, "session gone");
        assert_eq!(without_port("[2001:db8::7]:443"), "2001:db8::7");
        assert_eq!(without_port("2001:db8::7"), "2001:db8::7");
    }

    #[test]
    fn reads_a_mythic_task_export() {
        let parsed = parse(Tool::Mythic, MYTHIC, 0).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(
            parsed.examples,
            [
                "task 3: no command_name",
                "task 4: no display_id or id",
                "task 5: a time that could not be read",
                "task 6: not an object",
            ]
        );
        let first = &parsed.entries[0];
        assert_eq!(first.at, "2026-02-11T16:02:11Z");
        assert_eq!(first.operator, "switch");
        assert_eq!(first.command, "shell whoami /priv");
        assert_eq!(first.destination, "192.0.2.77");
        assert_eq!(first.host, "APP02");
        assert_eq!(first.user_context, "webadmin");
        assert_eq!(first.techniques, ["T1059", "T1033"]);
        assert_eq!(first.output.text, "SeDebugPrivilege Enabled");
        assert_eq!(first.detail, "task 7, callback 2");
        assert_eq!(parsed.entries[1].operator, NO_OPERATOR);
        assert_eq!(parsed.entries[1].command, "ls");

        // The same tasks as a bare list or under "task".
        let document: Value = serde_json::from_str(MYTHIC).unwrap();
        for other in [
            document["data"]["task"].to_string(),
            document["data"].to_string(),
        ] {
            assert_eq!(parse(Tool::Mythic, &other, 0).unwrap().entries.len(), 2);
        }
    }

    #[test]
    fn a_file_of_another_tool_is_refused() {
        let sliver = sliver_log();
        let files = [
            (Tool::CobaltStrike, BEACON),
            (Tool::Sliver, sliver.as_str()),
            (Tool::Mythic, MYTHIC),
        ];
        for (chosen, _) in files {
            for (actual, text) in files {
                let result = parse(chosen, text, 2026);
                if chosen == actual {
                    assert!(result.is_ok(), "{chosen:?}");
                    continue;
                }
                let refused = result.unwrap_err().to_string();
                assert!(
                    refused.contains(&format!("looks like a {}", actual.label()))
                        && refused.contains(&format!("not a {}", chosen.label())),
                    "{refused}"
                );
            }
            for other in [
                "",
                "hello",
                "<nmaprun/>",
                "[]",
                "{}",
                r#"[{"template-id":"x"}]"#,
                r#"{"template-id":"x","host":"h"}"#,
            ] {
                let refused = parse(chosen, other, 2026).unwrap_err().to_string();
                assert!(refused.starts_with("This is not a "), "{other}: {refused}");
            }
        }
        assert!(Tool::from_key("havoc").is_err());
    }

    /// The parsers take untrusted files: whatever the bytes, they return.
    #[test]
    fn hostile_input_never_panics() {
        let read = |tool: Tool, bytes: &[u8]| {
            let text = String::from_utf8_lossy(bytes);
            if let Ok(parsed) = parse(tool, &text, 2026) {
                for entry in parsed.entries {
                    let command = clip(&entry.command, MAX_COMMAND).len();
                    assert!(command <= MAX_COMMAND);
                    assert!(entry.output.finish().len() <= MAX_OUTPUT + 200);
                    assert!(entry.operator.len() <= MAX_FIELD);
                }
                assert!(parsed.examples.len() <= MAX_EXAMPLES);
                assert!(
                    parsed
                        .examples
                        .iter()
                        .all(|e| e.len() <= EXAMPLE_BYTES + 40)
                );
            }
        };
        let sliver = sliver_log();
        let samples = [BEACON, sliver.as_str(), MYTHIC];
        let tools = [Tool::CobaltStrike, Tool::Sliver, Tool::Mythic];
        for tool in tools {
            for sample in samples {
                // Cut anywhere, including inside a character or an escape.
                for end in 0..=sample.len() {
                    read(tool, &sample.as_bytes()[..end]);
                }
                // One byte at a time replaced with one that is not UTF-8.
                for at in (0..sample.len()).step_by(7) {
                    let mut bytes = sample.as_bytes().to_vec();
                    bytes[at] = 0xff;
                    read(tool, &bytes);
                }
            }
            let long = "A".repeat(600_000);
            let wide = "é".repeat(300_000);
            for garbage in [
                vec![0_u8; 4_096],
                vec![0xff; 4_096],
                b"\xef\xbb\xbf".to_vec(),
                b"99/99 99:99:99 UTC [input] <x> y".to_vec(),
                b"02/11 14:24:01 UTC [input] <".to_vec(),
                b"02/11 14:24:01 UTC [".to_vec(),
                b"02/11 14:24:01 \xc3\xa9\xc3\xa9\xc3\xa9 [input] <a> b".to_vec(),
                b"02/11 14:24:0\xc3\xa9 UTC [input] <a> b".to_vec(),
                format!("02/11 14:24:01 UTC [input] <{long}> {long}").into_bytes(),
                format!("02/11 14:24:01 UTC [input] <a> b\n02/11 14:24:02 UTC [output]\n{wide}\n{wide}")
                    .into_bytes(),
                format!("02/11 14:24:01 UTC [metadata] {long} <- {wide}; computer: {wide}").into_bytes(),
                format!(r#"{{"time":"2026-02-11T15:00:00Z","msg":"{long}"}}"#).into_bytes(),
                audit("2026-02-11T15:00:00Z", &wide, json!({ "Path": long, "Request": { "BeaconID": wide } }), None)
                    .into_bytes(),
                format!("{}1{}", "[".repeat(5_000), "]".repeat(5_000)).into_bytes(),
                format!(r#"[{{"id":1,"command_name":"{long}","timestamp":"2026-02-11T15:00:00Z","display_params":"{wide}","callback":{{"ip":"[[[","host":"{wide}"}},"responses":[{{"response_text":"{long}"}}]}}]"#)
                    .into_bytes(),
                br#"[{"id":99999999999999999999999,"command_name":"x","timestamp":"2026-02-11T15:00:00Z"}]"#.to_vec(),
                br#"{"data":{"task":{"command_name":1}}}"#.to_vec(),
            ] {
                read(tool, &garbage);
            }
        }
    }

    #[test]
    fn long_output_and_fields_are_cut_and_say_so() {
        let big = "x".repeat(MAX_OUTPUT);
        let log = format!(
            "02/11 14:24:01 UTC [input] <{}> run\n02/11 14:24:02 UTC [output]\n{big}\n{big}\n",
            "n".repeat(500)
        );
        let mut parsed = parse(Tool::CobaltStrike, &log, 2026).unwrap();
        let entry = parsed.entries.remove(0);
        assert_eq!(entry.operator.len(), MAX_FIELD);
        let output = entry.output.finish();
        assert!(output.len() < MAX_OUTPUT + 200);
        assert!(
            output.ends_with(&format!(
                "[Cut by the import: the log holds {} bytes here, the first {MAX_OUTPUT} are kept.]",
                2 * MAX_OUTPUT + 3 + "02/11 14:24:02 UTC [output]\n".len()
            )),
            "{}",
            &output[output.len() - 120..]
        );
    }

    #[test]
    fn identity_is_the_command_not_the_file_or_its_output() {
        let twice = "02/11 14:24:01 UTC [input] <neo> pwd\n".repeat(2);
        let parsed = parse(Tool::CobaltStrike, &twice, 2026).unwrap();
        let ids = identities(Tool::CobaltStrike, &parsed.entries);
        assert_ne!(
            ids[0], ids[1],
            "the same command twice in one second is two entries"
        );
        assert!(ids.iter().all(|id| id.len() == ID_LEN));

        // More output arrived for the first command; a third command follows.
        let longer = format!(
            "02/11 14:24:01 UTC [input] <neo> pwd\n02/11 14:24:09 UTC [output]\nC:\\\n{}",
            "02/11 14:24:01 UTC [input] <neo> pwd\n02/11 14:25:00 UTC [input] <neo> ls\n"
        );
        let later = parse(Tool::CobaltStrike, &longer, 2026).unwrap();
        let later = identities(Tool::CobaltStrike, &later.entries);
        assert_eq!(later[..2], ids[..]);
        // Another year, operator or tool is another entry.
        let other_year = parse(Tool::CobaltStrike, &twice, 2025).unwrap();
        assert_ne!(
            identities(Tool::CobaltStrike, &other_year.entries)[0],
            ids[0]
        );
        assert_ne!(identities(Tool::Sliver, &parsed.entries)[0], ids[0]);

        let note = format!("Imported from x. {MARK}{}.", ids[0]);
        let have = known(vec![
            (note,),
            ("typed by hand".into(),),
            (format!("{MARK}short"),),
        ]);
        assert_eq!(have, HashSet::from([ids[0].clone()]));
    }

    async fn workspace() -> (SqlitePool, CurrentUser) {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        for sql in [
            "INSERT INTO users (username, display_name, password_hash) VALUES ('a', 'Ann', 'x')",
            "INSERT INTO engagements (name, client, kind, starts_on, ends_on, status)
             VALUES ('E', 'C', 'K', '2026-02-01', '2026-03-01', 'active')",
            "INSERT INTO oplog_entries (engagement_id, at, operator_id, operator, command, output, note)
             VALUES (1, '2026-02-11T14:24:01Z', 1, 'Ann', 'shell whoami', 'by hand', 'typed')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let user = CurrentUser {
            id: 1,
            username: "a".into(),
            display_name: "Ann".into(),
            is_admin: false,
        };
        (pool, user)
    }

    fn upload<'a>(tool: &'a str, file_name: &'a str, content: &'a str) -> Upload<'a> {
        Upload {
            tool,
            file_name,
            content: content.as_bytes(),
            year: None,
        }
    }

    async fn count(pool: &SqlitePool, sql: &'static str) -> i64 {
        sqlx::query_as::<_, (i64,)>(sql)
            .fetch_one(pool)
            .await
            .unwrap()
            .0
    }

    #[tokio::test]
    async fn importing_again_adds_only_what_is_new_and_changes_nothing() {
        let (pool, user) = workspace().await;
        const ENTRIES: &str = "SELECT COUNT(*) FROM oplog_entries";
        const ACTIVITY: &str = "SELECT COUNT(*) FROM activity WHERE action = 'import.applied'";

        // A preview says what is there and stores nothing.
        let file = "../../etc/beacon_1234.log";
        let seen = import(
            &pool,
            1,
            &user,
            upload("cobalt-strike", file, BEACON),
            false,
        )
        .await
        .unwrap();
        assert_eq!((seen.new, seen.skipped, seen.applied), (2, 0, false));
        assert_eq!(seen.file, "beacon_1234.log", "a name, never a path");
        assert_eq!(seen.year, Some(2026), "the year the engagement starts in");
        assert_eq!(seen.first, "2026-02-11T14:24:01Z");
        assert_eq!(seen.last, "2026-02-11T14:30:10Z");
        assert_eq!(seen.operators, ["neo", "trinity"]);
        assert_eq!(seen.hosts, ["WS01"]);
        assert_eq!(seen.ignored, 1);
        assert_eq!(
            seen.sample[0],
            "2026-02-11T14:24:01Z · neo · WS01 · shell whoami"
        );
        assert_eq!(count(&pool, ENTRIES).await, 1);
        assert_eq!(count(&pool, ACTIVITY).await, 0);

        let done = import(&pool, 1, &user, upload("cobalt-strike", file, BEACON), true)
            .await
            .unwrap();
        assert_eq!((done.new, done.skipped), (2, 0));
        assert_eq!(count(&pool, ENTRIES).await, 3);
        assert_eq!(count(&pool, ACTIVITY).await, 1);

        type Row = (Option<i64>, String, String, String, String, String, String);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT operator_id, operator, tool, destination, user_context, output, note
             FROM oplog_entries ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        // The entry typed by hand at the same second with the same command
        // is another entry, and is as it was.
        assert_eq!(
            rows[0],
            (
                Some(1),
                "Ann".into(),
                String::new(),
                String::new(),
                String::new(),
                "by hand".into(),
                "typed".into()
            )
        );
        let (operator_id, operator, tool, destination, user_context, output, note) = &rows[1];
        assert_eq!(*operator_id, None, "a C2 operator is not an RFWT user");
        assert_eq!(
            (
                operator.as_str(),
                tool.as_str(),
                destination.as_str(),
                user_context.as_str()
            ),
            ("neo", "Cobalt Strike", "192.0.2.15", "jdoe")
        );
        assert!(output.contains("example\\jdoe"), "{output}");
        assert!(
            note.starts_with(
                "Imported from Cobalt Strike beacon log beacon_1234.log by Ann. Host WS01. \
                 process rundll32.exe, pid 4321. Import id c2:"
            ),
            "{note}"
        );
        assert!(
            rows[2]
                .6
                .contains("The log names T9999, not in the bundled ATT&CK list."),
            "{}",
            rows[2].6
        );
        let tagged: Vec<(String,)> =
            sqlx::query_as("SELECT technique FROM oplog_techniques ORDER BY oplog_id, technique")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(tagged, [("T1059".to_owned(),), ("T1113".to_owned(),)]);

        // The same file again, under another name: nothing new, nothing logged.
        let again = import(
            &pool,
            1,
            &user,
            upload("cobalt-strike", "copy.log", BEACON),
            true,
        )
        .await
        .unwrap();
        assert_eq!((again.new, again.skipped), (0, 2));
        assert_eq!(count(&pool, ENTRIES).await, 3);
        assert_eq!(count(&pool, ACTIVITY).await, 1);

        // The log grew: only the new command is added, and the entries
        // already here keep the output they were imported with.
        let longer = format!(
            "{BEACON}02/11 14:40:00 UTC [output]\nlate output\n02/11 14:45:00 UTC [input] <neo> ps\n"
        );
        let grown = import(
            &pool,
            1,
            &user,
            upload("cobalt-strike", file, &longer),
            true,
        )
        .await
        .unwrap();
        assert_eq!((grown.new, grown.skipped), (1, 2));
        assert_eq!(count(&pool, ENTRIES).await, 4);
        assert_eq!(
            count(
                &pool,
                "SELECT COUNT(*) FROM oplog_entries WHERE output LIKE '%late output%'"
            )
            .await,
            0
        );
        let after: Vec<Row> = sqlx::query_as(
            "SELECT operator_id, operator, tool, destination, user_context, output, note
             FROM oplog_entries ORDER BY id LIMIT 3",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(after, rows);

        // Another year is another set of commands; a year out of range is refused.
        let mut other = upload("cobalt-strike", file, BEACON);
        other.year = Some(2025);
        let seen = import(&pool, 1, &user, other, false).await.unwrap();
        assert_eq!((seen.new, seen.first.as_str()), (2, "2025-02-11T14:24:01Z"));
        let mut bad = upload("cobalt-strike", file, BEACON);
        bad.year = Some(26);
        assert!(import(&pool, 1, &user, bad, false).await.is_err());
    }

    #[tokio::test]
    async fn sliver_and_mythic_imports_are_stored_and_repeatable() {
        let (pool, user) = workspace().await;
        let sliver = sliver_log();
        for (tool, name, text, new) in [
            ("sliver", "audit.json", sliver.as_str(), 2),
            ("mythic", "tasks.json", MYTHIC, 2),
        ] {
            let done = import(&pool, 1, &user, upload(tool, name, text), true)
                .await
                .unwrap();
            assert_eq!(
                (done.new, done.skipped, done.year),
                (new, 0, None),
                "{tool}"
            );
            let again = import(&pool, 1, &user, upload(tool, name, text), true)
                .await
                .unwrap();
            assert_eq!((again.new, again.skipped), (0, new), "{tool}");
        }
        let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
            "SELECT tool, operator, source, destination, command FROM oplog_entries
             WHERE operator_id IS NULL ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(
            rows[0],
            (
                "Sliver".into(),
                "morpheus".into(),
                "203.0.113.9".into(),
                "db01".into(),
                r#"Execute {"Args":["/all"],"Path":"whoami"}"#.into()
            )
        );
        assert_eq!(rows[2].0, "Mythic");
        assert_eq!(rows[2].4, "shell whoami /priv");
        assert_eq!(
            count(
                &pool,
                "SELECT COUNT(*) FROM oplog_techniques t JOIN oplog_entries o ON o.id = t.oplog_id
                 WHERE o.tool = 'Mythic'"
            )
            .await,
            2
        );

        // Too large a file is refused before it is read.
        let huge = vec![b'a'; MAX_C2_BYTES + 1];
        let refused = import(
            &pool,
            1,
            &user,
            Upload {
                tool: "sliver",
                file_name: "audit.json",
                content: &huge,
                year: None,
            },
            true,
        )
        .await
        .unwrap_err();
        assert!(refused.to_string().contains("20 MB"));
        // Bytes that are not UTF-8 are read, not refused.
        let mut bytes = BEACON.as_bytes().to_vec();
        bytes.extend_from_slice(b"02/11 15:00:00 UTC [input] <neo> type \xff\xfe.txt\n");
        let seen = import(
            &pool,
            1,
            &user,
            Upload {
                tool: "cobalt-strike",
                file_name: "b.log",
                content: &bytes,
                year: None,
            },
            false,
        )
        .await
        .unwrap();
        assert_eq!(seen.new, 3);
        assert!(
            seen.sample[2].ends_with("type \u{fffd}\u{fffd}.txt"),
            "{:?}",
            seen.sample
        );
    }
}
