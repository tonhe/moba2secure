# moba2secure

A Python script to convert MobaXterm `.mobaconf` session files into SecureCRT XML format.

Moving from MobaXterm to SecureCRT? This script reads your MobaXterm bookmarks and spits out a SecureCRT XML config you can import directly. It keeps your folder structure, hostnames, ports, and usernames intact so you don't have to recreate hundreds of sessions by hand.

## Features

- Reads all SSH and Telnet sessions from `.mobaconf` bookmark sections
- Keeps the full folder/subfolder hierarchy as SecureCRT nested session folders
- Pulls hostname, port, and username out of MobaXterm's compact format
- Outputs valid SecureCRT XML with solid defaults (Xterm emulation, modern ciphers, UTF-8)
- Can override all session usernames with a single value via `-u`
- Dry-run mode lets you preview what got parsed before writing anything
- No external dependencies, just Python standard library

## Requirements

- Python 3.10+

## Usage

### Basic conversion

```bash
python moba2secure.py sessions.mobaconf
```

Creates `sessions_securecrt.xml` in the same directory.

### Specify output file

```bash
python moba2secure.py sessions.mobaconf -o my_sessions.xml
```

### Override username for all sessions

```bash
python moba2secure.py sessions.mobaconf -u jdoe
```

### Dry-run (preview without writing)

```bash
python moba2secure.py sessions.mobaconf --dry-run
```

Example output:

```
Parsed 128 sessions from sessions.mobaconf

  Firewalls/
    fw-01 -> fw-01.example.org:22
    fw-02 -> fw-02.example.org:22

  Sites/New York/Building A/
    sw-1a-1 (tony@) -> sw-1a-1.example.org:22
    sw-1a-2 (tony@) -> sw-1a-2.example.org:22
```

## Importing into SecureCRT

1. Run the script to generate the XML file
2. Open SecureCRT
3. Go to **File > Import / Export > Import Settings**
4. Select the generated `.xml` file
5. Your sessions show up under the same folder structure from MobaXterm

> **Note:** Passwords don't carry over. MobaXterm and SecureCRT use different encryption, so you'll need to re-enter passwords or set up key-based auth after importing.

## What gets converted

| MobaXterm field | SecureCRT field | Notes |
|---|---|---|
| Session name | Session key name | Username suffix `([user])` is stripped |
| Hostname / IP | `Hostname` | Pulled from the session data, not the display name |
| Port | `[SSH2] Port` | Defaults to 22 if not specified |
| Username | `Username` | Pulled from `[brackets]` in data or display name |
| Folder path (`SubRep`) | Nested `<key>` elements | Full hierarchy preserved |

## What doesn't get converted

- **Passwords** - can't be transferred between the two apps
- **SSH keys** - set these up in SecureCRT after import
- **Terminal color schemes** - SecureCRT has its own color scheme system
- **Font settings** - platform-specific, not portable
- **RDP, SFTP, Serial sessions** - only SSH and Telnet sessions are converted

## Default session settings

Each converted session gets these SecureCRT defaults:

| Setting | Value |
|---|---|
| Protocol | SSH2 |
| Emulation | Xterm |
| Terminal size | 175 x 39 |
| Scrollback | 128,000 lines |
| Auto reconnect | Enabled |
| Encoding | UTF-8 |
| Ciphers | AES-256-CTR, AES-192-CTR, AES-128-CTR, and others |
| MACs | HMAC-SHA2-512-ETM, HMAC-SHA2-512, HMAC-SHA2-256, and others |

## File format details

### MobaXterm `.mobaconf`

INI-style format with `[Bookmarks_N]` sections. Each section has a `SubRep=` line for the folder path (backslash-separated) and session entries like:

```
SessionName=#IconID#0%hostname%port%[username]%...
```

### SecureCRT XML

VanDyke registry-style XML with nested `<key>` elements for folders and sessions, containing `<dword>`, `<string>`, and other typed value elements.

## License

MIT
