#!/usr/bin/env python3
"""
moba2secure - Convert MobaXterm .mobaconf session files to SecureCRT XML format.

Parses MobaXterm bookmark sections from .mobaconf files and generates a SecureCRT-
compatible XML file that can be imported via File > Import > Import Settings.
"""

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from xml.dom import minidom


@dataclass
class MobaSession:
    """Represents a parsed MobaXterm session."""
    name: str
    hostname: str
    port: int = 22
    username: str = ""
    protocol: str = "SSH2"  # "SSH2" or "Telnet"
    folder_path: list = field(default_factory=list)


def parse_mobaconf(filepath: Path) -> list[MobaSession]:
    """Parse a .mobaconf file and extract SSH sessions with folder hierarchy."""
    content = filepath.read_text(encoding="utf-8", errors="replace")
    lines = content.splitlines()

    sessions = []
    current_folder_parts: list[str] = []
    in_bookmarks = False

    for line in lines:
        line = line.strip()

        # Detect bookmark section headers
        if re.match(r"\[Bookmarks(_\d+)?\]", line):
            in_bookmarks = True
            current_folder_parts = []
            continue

        # Detect non-bookmark sections — stop parsing bookmarks
        if line.startswith("[") and not line.startswith("[Bookmarks"):
            in_bookmarks = False
            continue

        if not in_bookmarks:
            continue

        # Parse SubRep (folder path)
        if line.startswith("SubRep="):
            subrep = line[len("SubRep="):]
            current_folder_parts = [p for p in subrep.split("\\") if p] if subrep else []
            continue

        # Skip non-session lines
        if line.startswith("ImgNum=") or not line or "=#" not in line:
            continue

        # Parse session entry: SessionName=#IconID#field1%field2%...
        session = _parse_session_line(line, current_folder_parts)
        if session:
            sessions.append(session)

    return sessions


def _parse_session_line(line: str, folder_parts: list[str]) -> MobaSession | None:
    """Parse a single MobaXterm session line into a MobaSession."""
    # Split on first =#
    match = re.match(r"^(.+?)=#(\d+)#(.+)$", line)
    if not match:
        return None

    display_name = match.group(1).strip()
    data = match.group(3)

    # The data section is split by # into major groups, then by % within each group.
    # First major group contains connection info: field0%hostname%port%username%...
    major_parts = data.split("#")
    fields = major_parts[0].split("%")

    # fields[0] = session type flag (0 = SSH, 1 = Telnet)
    # fields[1] = hostname
    # fields[2] = port
    # fields[3] = username (may have [brackets])
    session_type = fields[0] if len(fields) > 0 else "0"
    if session_type not in ("0", "1"):
        return None  # unsupported session type

    protocol = "Telnet" if session_type == "1" else "SSH2"
    default_port = 23 if protocol == "Telnet" else 22

    hostname = fields[1] if len(fields) > 1 else ""
    if not hostname:
        return None

    port = default_port
    if len(fields) > 2 and fields[2]:
        try:
            port = int(fields[2])
        except ValueError:
            port = default_port

    username = ""
    if len(fields) > 3 and fields[3]:
        username = fields[3].strip("[]")

    # If username wasn't in the data fields, try extracting from display name
    # MobaXterm often puts it as "hostname ([username])"
    if not username:
        name_match = re.search(r"\(?\[([^\]]+)\]\)?", display_name)
        if name_match:
            username = name_match.group(1)

    # Clean display name — remove the username suffix for the SecureCRT session name
    session_name = re.sub(r"\s*\(?\[[^\]]*\]\)?\s*$", "", display_name).strip()
    if not session_name:
        session_name = display_name

    return MobaSession(
        name=session_name,
        hostname=hostname,
        port=port,
        username=username,
        protocol=protocol,
        folder_path=list(folder_parts),
    )


def build_securecrt_xml(sessions: list[MobaSession], username_override: str | None = None) -> str:
    """Build a SecureCRT XML string from parsed MobaXterm sessions."""
    root = ET.Element("VanDyke", version="3.0")
    sessions_key = ET.SubElement(root, "key", name="Sessions")

    for session in sessions:
        # Navigate/create folder hierarchy
        parent = sessions_key
        for folder in session.folder_path:
            existing = parent.find(f"key[@name='{_xml_safe(folder)}']")
            if existing is not None:
                parent = existing
            else:
                parent = ET.SubElement(parent, "key", name=_xml_safe(folder))

        # Create session key
        session_key = ET.SubElement(parent, "key", name=_xml_safe(session.name))
        username = username_override if username_override else session.username

        # Connection settings
        _add_string(session_key, "Hostname", session.hostname)
        _add_string(session_key, "Protocol Name", session.protocol)
        _add_string(session_key, "Emulation", "Xterm")

        if session.protocol == "Telnet":
            _add_dword(session_key, "Port", session.port)
        else:
            _add_dword(session_key, "[SSH2] Port", session.port)
            _add_string(session_key, "Username", username)
            _add_string(session_key, "SSH2 Authentications V2", "password,publickey,keyboard-interactive,gssapi")
            _add_string(session_key, "Cipher List", "aes256-ctr,aes192-ctr,aes128-ctr,aes256-cbc,aes192-cbc,aes128-cbc,twofish-cbc,blowfish-cbc,3des-cbc,arcfour")
            _add_string(session_key, "MAC List", "hmac-sha2-512-etm@openssh.com,hmac-sha2-512,hmac-sha2-256,hmac-sha1,hmac-sha1-96,hmac-md5,hmac-md5-96,umac-64@openssh.com")
            _add_dword(session_key, "Session Password Saved", 0)

        # Terminal settings
        _add_dword(session_key, "ANSI Color", 1)
        _add_dword(session_key, "Cols", 175)
        _add_dword(session_key, "Rows", 39)
        _add_dword(session_key, "Scrollback", 128000)

        # Session flags
        _add_dword(session_key, "Is Session", 1)
        _add_dword(session_key, "Auto Reconnect", 2)
        _add_dword(session_key, "Request pty", 1)
        _add_dword(session_key, "Request Shell", 1)

        # Misc defaults
        _add_string(session_key, "Color Scheme", "Traditional")
        _add_string(session_key, "Keymap Name", "Xterm")
        _add_dword(session_key, "Line Send Delay", 5)
        _add_dword(session_key, "Idle Timeout", 300)
        _add_dword(session_key, "Vertical Scrollbar", 1)
        _add_dword(session_key, "Line Wrap", 1)
        _add_string(session_key, "Output Transformer Name", "UTF-8")

    # Pretty-print the XML
    rough = ET.tostring(root, encoding="unicode", xml_declaration=False)
    parsed = minidom.parseString(rough)
    pretty = parsed.toprettyxml(indent="\t", encoding=None)

    # Remove the minidom XML declaration and use our own
    lines = pretty.splitlines()
    if lines and lines[0].startswith("<?xml"):
        lines = lines[1:]
    xml_output = '<?xml version="1.0" encoding="UTF-8"?>\n' + "\n".join(lines)

    # Remove extra blank lines minidom sometimes adds
    xml_output = re.sub(r"\n{3,}", "\n\n", xml_output)
    return xml_output


def _xml_safe(text: str) -> str:
    """Ensure text is safe for XML attribute values."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _add_dword(parent: ET.Element, name: str, value: int):
    el = ET.SubElement(parent, "dword", name=name)
    el.text = str(value)


def _add_string(parent: ET.Element, name: str, value: str):
    el = ET.SubElement(parent, "string", name=name)
    el.text = value if value else None


def main():
    parser = argparse.ArgumentParser(
        description="Convert MobaXterm .mobaconf session files to SecureCRT XML format.",
        epilog="Example: python moba2secure.py sessions.mobaconf -o securecrt_sessions.xml",
    )
    parser.add_argument("input", type=Path, help="Path to the .mobaconf file")
    parser.add_argument("-o", "--output", type=Path, default=None,
                        help="Output XML file path (default: <input_stem>_securecrt.xml)")
    parser.add_argument("-u", "--username", type=str, default=None,
                        help="Override all session usernames with this value")
    parser.add_argument("--dry-run", action="store_true",
                        help="Parse and print session summary without writing XML")

    args = parser.parse_args()

    if not args.input.exists():
        print(f"Error: Input file not found: {args.input}", file=sys.stderr)
        sys.exit(1)

    sessions = parse_mobaconf(args.input)

    if not sessions:
        print("No sessions found in the input file.", file=sys.stderr)
        sys.exit(1)

    print(f"Parsed {len(sessions)} sessions from {args.input.name}")

    if args.dry_run:
        folders = {}
        for s in sessions:
            path = "/".join(s.folder_path) if s.folder_path else "(root)"
            folders.setdefault(path, []).append(s)

        for folder, folder_sessions in sorted(folders.items()):
            print(f"\n  {folder}/")
            for s in folder_sessions:
                user_str = f" ({s.username}@)" if s.username else ""
                proto_str = " [telnet]" if s.protocol == "Telnet" else ""
                print(f"    {s.name}{user_str} -> {s.hostname}:{s.port}{proto_str}")
        return

    output_path = args.output or args.input.with_name(f"{args.input.stem}_securecrt.xml")
    xml_content = build_securecrt_xml(sessions, username_override=args.username)
    output_path.write_text(xml_content, encoding="utf-8")

    print(f"Written to {output_path}")


if __name__ == "__main__":
    main()
