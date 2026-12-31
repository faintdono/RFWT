# C2 log import

RFWT reads the log of a C2 framework into the operation log: one entry per command an operator gave an implant. It reads three files:

| Tool | File | One entry per |
|---|---|---|
| Cobalt Strike | A beacon log, `logs/<date>/<ip>/beacon_<id>.log` on the team server | `[input]` line |
| Sliver | The server's audit log, `audit.json` | Call that names a session or a beacon |
| Mythic | A JSON export of tasks | Task |

Import from the Operation log page ("Import C2 log"), over the REST API (`POST /api/v1/engagements/{id}/oplog/import`) or with the MCP tool `import_c2_log`. All three need the right to add log entries: a member who can contribute, or a read-write token.

**None of this has been run against the tools themselves.** The parsers were written from the layouts described below and tested with made-up samples. Each section says which parts were checked against a public source and which rest on memory. Look at the preview before importing: it gives the number of entries, the time range, the operators and hosts found, and the lines that could not be read.

## What every import does

- **Preview first.** Nothing is stored until you import. The preview and the import read the file the same way.
- **Nothing is guessed.** A line or record that does not match the layout is counted as unreadable and the first five are shown. It is not imported. A file of another tool is refused and named.
- **An imported entry says so.** Its Tool is `Cobalt Strike`, `Sliver` or `Mythic`, and its note starts with `Imported from <tool> <kind of file> <file name> by <who imported it>` and ends with `Import id c2:<32 hex digits>`. The operator is the name in the log, kept as text. It is not tied to an RFWT account, so only a PM can delete an imported entry.
- **Repeatable.** Importing the same file again, or a longer copy of the same log later, adds only what is new. Existing entries are never changed or removed, whether typed by hand or imported.
- **Times are UTC.** See each tool for how its times are read.
- **ATT&CK ids only from the log.** A technique is attached only when the log names its id and the id is in RFWT's bundled list. An id the list does not have is written in the note. Nothing is inferred from a command's name.
- **Limits.** A file up to 20 MB (the MCP endpoint accepts less: about 2 MB per call) and 10,000 commands. A command is kept up to 20,000 bytes and its output up to 100,000 bytes. What is cut is said in the entry, with the size the log held. The file's name is only shown, never used as a path. The file itself is not kept; its SHA-256 is written to the activity log.

### When two entries are the same

The import id is the first 32 hex digits of the SHA-256 of these, joined:

1. the tool,
2. the time in UTC,
3. the operator,
4. the implant (see each tool),
5. the command, and
6. which one it is among the entries of the file that agree on all of the above (first, second, ...), so the same command given twice in one second stays two entries.

The file's name and the output are not part of it. A renamed file therefore adds nothing twice, and when a log has grown, the entries imported earlier keep the output they were imported with. An entry that was deleted is imported again by a later import of the same log, because its id is gone with it. For a Cobalt Strike log the year you give is part of the time, so the same file imported under two different years gives two sets of entries.

## Cobalt Strike

The team server's text log of one beacon. Each line starts with the month, day, time and time zone, then a tag in brackets:

```
02/11 14:23:45 UTC [metadata] 198.51.100.20 <- 192.0.2.15; computer: WS01; user: jdoe; process: rundll32.exe; pid: 4321; os: Windows; version: 10.0; build: 19045; beacon arch: x64 (x64)
02/11 14:24:01 UTC [input] <neo> shell whoami
02/11 14:24:01 UTC [task] <T1059> Tasked beacon to run: whoami
02/11 14:24:05 UTC [checkin] host called home, sent: 37 bytes
02/11 14:24:05 UTC [output]
received output:
example\jdoe

02/11 14:30:10 UTC [input] <trinity> screenshot
02/11 14:30:10 UTC [task] <T1113> Tasked beacon to take screenshot
```

How each line is read:

| Line | What happens |
|---|---|
| `[metadata] <external> <- <internal>; computer: ..; user: ..; process: ..; pid: ..` | Describes the beacon for the entries after it. Destination is the internal address when it is an IP address, otherwise the computer name. User context is `user`. The computer, process and pid go in the note. |
| `[input] <operator> command` | A new entry. Without `<operator>` the operator is `(not named in the log)`. |
| `[task] <T1059, T1106> text` | The ids are attached to the entry of the last `[input]` and the line is added to its output. Before any `[input]` in the file, the task becomes an entry of its own with the text as its command. |
| `[output]`, `[error]`, `[indicator]` | The line, and for `[output]` and `[error]` the lines without a time that follow, are added to the output of the last entry. Before any entry they are counted as "not commands". |
| `[checkin]` | Counted as "not commands". |
| Any other tag, or a line with no time outside an output block | Unreadable. |

Things to know:

- **Output is placed by position.** The log does not say which command an output belongs to. An entry's Output is the log's own lines between its command and the next one, times included. The output of a slow task can therefore sit under a later command, and a task started from a menu is listed under the command typed before it.
- **The year.** A line has no year. Give it in the form or as `year`; left out, the year the engagement starts in is used. The preview shows the year used and the resulting time range. A date that does not exist in that year (29 February) is unreadable.
- **The time zone.** Only `UTC` (or `GMT`) is accepted. A log in another zone is refused, because a zone's short name does not say which offset it is. Run the team server in UTC.
- **The implant** in the import id is the internal address, computer and pid of the `[metadata]` line. The beacon id in the file's name is not used.
- An output that itself contains lines shaped like log lines (a beacon log printed with `type`) is read as log lines.

Checked: the line start (`MM/DD HH:MM:SS UTC`), the tags `metadata`, `input`, `task`, `checkin`, `output`, `error`, `indicator`, the `<operator>` of an input line, the `<T1113, T1093>` of a task line and the layout of the metadata line agree with the Cobalt Strike log parser of the RedELK project (<https://github.com/outflanknl/RedELK/blob/master/elkserver/mounts/logstash-config/redelk-main/conf.d/51-filter-c2-cobaltstrike_logstash.conf>), a third party, not the vendor. From memory: that output follows its `[output]` line on lines without a time, and the wording of the sample lines. Cobalt Strike's own documentation was not consulted for the layout.

## Sliver

The server's audit log, `audit.json` in its log directory: one JSON object per line.

```
{"level":"info","msg":"{\"request\":\"{\\\"Path\\\":\\\"whoami\\\",\\\"Args\\\":[\\\"/all\\\"],\\\"Request\\\":{\\\"SessionID\\\":\\\"5d1c\\\",\\\"Timeout\\\":60}}\",\"method\":\"/rpcpb.SliverRPC/Execute\",\"session\":\"{\\\"ID\\\":\\\"5d1c\\\",\\\"Name\\\":\\\"QUIET_FERN\\\",\\\"Hostname\\\":\\\"db01\\\",\\\"Username\\\":\\\"EXAMPLE\\\\\\\\svc_sql\\\",\\\"RemoteAddress\\\":\\\"198.51.100.44:49823\\\"}\",\"remote_ip\":\"203.0.113.9:51234\",\"user\":\"morpheus\"}","time":"2026-02-11T15:00:05+01:00"}
```

Fields read:

| Field | Used for |
|---|---|
| `time` | When. A date and time with an offset; converted to UTC. Without an offset it is taken as UTC. |
| `msg` | A string holding a JSON object with the fields below. |
| `msg.method` | The call. Its last part (`Execute`) starts the command. |
| `msg.request` | A string holding the call's arguments as JSON. Its `Request.SessionID` or `Request.BeaconID` names the implant; a call with neither is counted as "not commands" (listing sessions, starting listeners, building implants). The rest of the arguments follow the call's name in the command, as JSON with sorted keys: `Execute {"Args":["/all"],"Path":"whoami"}`. |
| `msg.user` | Operator. |
| `msg.remote_ip` | Source, without the port. This is the address the operator's client connected from. |
| `msg.session` or `msg.beacon` | A string holding the implant as JSON, present while the server knew it. `Hostname` is the destination, `Username` the user context; `Name` and `RemoteAddress` go in the note. When it is absent, the entry has only the implant's id, in the note. |

A line that is not JSON, has no `time`, or whose `msg` or `request` is not a JSON object is unreadable.

Things to know:

- The audit log records calls, not what was typed in the console, and no output. The command is the call and its arguments, as logged. Sliver removes some arguments (file contents, secrets) before it writes the log.
- The session's internal address is not in the log, so the destination is a host name.
- **The implant** in the import id is the session or beacon id.

Checked against Sliver's source: the fields `request`, `method`, `session`, `beacon`, `remote_ip` and `user`, that `request`, `session` and `beacon` are JSON written into strings, that the implant is found through `Request.BeaconID` and `Request.SessionID`, and that `user` is the name in the operator's certificate (<https://github.com/BishopFox/sliver/blob/master/server/transport/middleware.go>); the file name `audit.json` and that the logger writes JSON (<https://github.com/BishopFox/sliver/blob/master/server/log/audit.go>). From memory: the outer keys `level`, `msg` and `time` and the form of the time, and the names `Hostname`, `Username`, `Name` and `RemoteAddress` inside the session and beacon.

## Mythic

Mythic has no single export file for tasks. RFWT accepts the answer to a GraphQL query on `task`, saved as JSON: either the whole answer (`{"data": {"task": [...]}}`), `{"task": [...]}`, or the list alone. A query that returns every field RFWT reads:

```graphql
query {
  task(order_by: {id: asc}) {
    id
    display_id
    command_name
    display_params
    original_params
    status_timestamp_preprocessing
    timestamp
    operator { username }
    callback { display_id host user ip }
    attacktasks { attack { t_num } }
    responses(order_by: {id: asc}) { response_text }
  }
}
```

```json
{"data": {"task": [
  {"id": 41, "display_id": 7, "command_name": "shell", "display_params": "whoami /priv",
   "status_timestamp_preprocessing": "2026-02-11T16:02:11.123456",
   "operator": {"username": "switch"},
   "callback": {"display_id": 2, "host": "APP02", "user": "webadmin", "ip": "[\"192.0.2.77\"]"},
   "attacktasks": [{"attack": {"t_num": "T1059"}}],
   "responses": [{"response_text": "SeDebugPrivilege Enabled"}]}
]}}
```

Fields read from each task:

| Field | Used for |
|---|---|
| `display_id`, else `id` | Needed. Written in the note. |
| `command_name` | Needed. Starts the command. |
| `display_params`, else `original_params`, else `params` | The first that is not empty follows the command's name. |
| `status_timestamp_preprocessing`, else `status_timestamp_submitted`, else `timestamp` | Needed: when. The first that is present. Without an offset it is taken as UTC; with one it is converted. |
| `operator.username` | Operator; `(not named in the log)` without it. |
| `callback.host`, `callback.user`, `callback.ip` | Destination is the first address in `ip` when it is an IP address, otherwise `host`. `ip` may be one address or a JSON list in a string. User context is `user`. |
| `callback.display_id`, else `callback.id`, else `callback_id` | **The implant** in the import id. |
| `attacktasks[].attack.t_num` | ATT&CK ids. |
| `responses[].response_text` | Output, joined in the order given. `response` (the raw bytes) is not read. |

A task without an id, a command name or a readable time is unreadable. A JSON list of anything but tasks is refused.

Checked against Mythic's source: the column names of a task, a callback, an operator and a technique (<https://github.com/its-a-feature/Mythic/tree/master/mythic-docker/src/database/structs>, files `Task.go`, `Callback.go`, `Operator.go`, `Attack.go`), and the names `operator`, `callback`, `attacktasks`, `attack`, `responses` and `response_text` in its GraphQL settings (<https://github.com/its-a-feature/Mythic/tree/master/hasura-docker/metadata/databases/default/tables>, files `public_task.yaml`, `public_attacktask.yaml`, `public_response.yaml`). From memory: that times are written without a zone and are UTC, that `status_timestamp_preprocessing` is when the operator gave the task, that a callback's `ip` is a JSON list in a string, and the query above, which was not run.

## REST and MCP

```
POST /api/v1/engagements/{id}/oplog/import
Authorization: Bearer <read-write token>
Content-Type: application/json

{"tool": "cobalt-strike", "file_name": "beacon_1234.log", "content": "<the file's text>", "year": 2026, "apply": false}
```

`tool` is `cobalt-strike`, `sliver` or `mythic`. `year` is only for Cobalt Strike. With `apply` false or left out, the answer says what would be added and nothing is stored; with `apply` true the new entries are added. The answer is the same in both cases:

```json
{"tool": "Cobalt Strike", "file": "beacon_1234.log", "new": 2, "skipped": 0,
 "first": "2026-02-11T14:24:01Z", "last": "2026-02-11T14:30:10Z",
 "operators": ["neo", "trinity"], "hosts": ["WS01"],
 "unreadable": 0, "examples": [], "ignored": 1,
 "sample": ["2026-02-11T14:24:01Z · neo · WS01 · shell whoami", "..."],
 "year": 2026, "applied": false}
```

`operators`, `hosts` and `sample` list the first fifty. The MCP tool `import_c2_log` takes the same fields plus `engagement_id` and returns the same answer.
