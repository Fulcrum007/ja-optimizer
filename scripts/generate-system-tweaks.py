"""Generate src/system_tweaks_data.rs from a Win11Debloat checkout.

Usage: python scripts/generate-system-tweaks.py --source C:\\path\\to\\Win11Debloat
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

CATEGORY_ORDER = None


def decode_reg(path: Path) -> str:
    raw = path.read_bytes()
    if raw[:2] == b"\xff\xfe":
        return raw.decode("utf-16-le")
    if raw[:2] == b"\xfe\xff":
        return raw.decode("utf-16-be")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def unescape_reg_string(value: str) -> str:
    out = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            out.append(value[i + 1])
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def split_value_line(line: str):
    line = line.strip()
    if line.startswith("@"):
        name = ""
        rest = line[1:].lstrip()
        if not rest.startswith("="):
            return None
        return name, rest[1:].strip()
    if not line.startswith('"'):
        return None
    i = 1
    name = []
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            name.append(line[i + 1])
            i += 2
            continue
        if ch == '"':
            break
        name.append(ch)
        i += 1
    rest = line[i + 1 :].lstrip()
    if not rest.startswith("="):
        return None
    return "".join(name), rest[1:].strip()


def parse_reg(path: Path):
    text = decode_reg(path)
    lines = []
    pending = ""
    for raw in text.splitlines():
        line = raw.rstrip("\r\n")
        if line.rstrip().endswith("\\") and not line.lstrip().startswith(";"):
            pending += line.rstrip()[:-1]
            continue
        lines.append(pending + line)
        pending = ""
    if pending:
        lines.append(pending)

    ops = []
    hive = None
    subkey = None
    for line in lines:
        s = line.strip()
        if not s or s.startswith(";"):
            continue
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1]
            if "\\" in section:
                hive, subkey = section.split("\\", 1)
                hive = hive.upper()
            else:
                hive, subkey = section.upper(), ""
            continue
        if hive is None or subkey is None:
            continue
        parsed = split_value_line(s)
        if parsed is None:
            continue
        name, rhs = parsed
        if rhs == "-":
            ops.append((hive, subkey, name, None, None))
            continue
        if rhs.startswith("dword:"):
            value = int(rhs.split(":", 1)[1], 16)
            ops.append((hive, subkey, name, 4, list(value.to_bytes(4, "little"))))
            continue
        if rhs.startswith('"'):
            inner = rhs[1:]
            if inner.endswith('"'):
                inner = inner[:-1]
            text_value = unescape_reg_string(inner)
            encoded = text_value.encode("utf-16-le") + b"\x00\x00"
            ops.append((hive, subkey, name, 1, list(encoded)))
            continue
        m = re.match(r"hex(?:\(([0-9a-fA-F]+)\))?:(.*)$", rhs)
        if m:
            kind = int(m.group(1), 16) if m.group(1) else 3
            data = []
            for part in m.group(2).split(","):
                part = part.strip()
                if part:
                    data.append(int(part, 16) & 0xFF)
            ops.append((hive, subkey, name, kind, data))
            continue
        raise ValueError(f"Unrecognized registry line in {path}: {s}")
    return ops


HIVES = {
    "HKEY_CURRENT_USER": "Hkcu",
    "HKEY_LOCAL_MACHINE": "Hklm",
    "HKEY_CLASSES_ROOT": "Hkcr",
    "HKEY_USERS": "Hku",
}


def bytes_literal(data):
    return "&[" + ",".join(f"0x{b:02x}" for b in data) + "]"


def rstr(value):
    return json.dumps(value, ensure_ascii=False)


def emit_ops(ops, indent="        "):
    out = []
    for hive, path, name, vtype, data in ops:
        if hive not in HIVES:
            raise ValueError(f"Unsupported hive {hive}")
        hive_ident = HIVES[hive]
        if data is None:
            value = "TweakValue::Delete"
        else:
            value = f"TweakValue::Raw {{ vtype: {vtype}, bytes: {bytes_literal(data)} }}"
        out.append(
            f'{indent}TweakOp {{ hive: Hive::{hive_ident}, path: r#"{path}"#, name: r#"{name}"#, value: {value} }},'
        )
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True)
    ap.add_argument("--output", default=str(Path(__file__).resolve().parent.parent / "src" / "system_tweaks_data.rs"))
    args = ap.parse_args()
    ref = Path(args.source)

    features_json = json.loads((ref / "Config/Features.json").read_text(encoding="utf-8-sig"))
    categories = {c["CategoryId"]: c["Name"] for c in features_json["Categories"]}
    lang = json.loads((ref / "Config/Languages/en-US/Features.json").read_text(encoding="utf-8-sig"))["Features"]
    features = features_json["Features"]

    def label(fid, field, default=""):
        return str(lang.get(fid, {}).get(field, default))

    generated = []
    seen = set()
    for feature in features:
        fid = feature["FeatureId"]
        if fid in seen:
            continue
        category_id = feature.get("Category")
        if not category_id:
            continue
        reg_key = feature.get("RegistryKey")
        if not reg_key:
            continue
        reg_path = ref / "Regfiles" / reg_key
        if not reg_path.exists():
            continue
        ops = parse_reg(reg_path)
        if not ops:
            continue
        undo_ops = []
        undo_key = feature.get("RegistryUndoKey")
        if undo_key:
            undo_path = ref / "Regfiles/Undo" / undo_key
            if undo_path.exists():
                undo_ops = parse_reg(undo_path)
        generated.append(
            {
                "id": fid,
                "category": categories.get(category_id, category_id),
                "label": label(fid, "Label", fid),
                "tooltip": label(fid, "ToolTip", ""),
                "requires_reboot": bool(feature.get("RequiresReboot")),
                "min_build": feature.get("MinVersion"),
                "max_build": feature.get("MaxVersion"),
                "ops": ops,
                "undo_ops": undo_ops,
            }
        )
        seen.add(fid)

    # Manual registry-backed versions for features that upstream applies with
    # special functions. They remain honest about what this build changes.
    manual = [
        {
            "id": "EnableNumLock",
            "category": "Keyboard & Mouse",
            "label": label("EnableNumLock", "Label", "Enable Num Lock at startup"),
            "tooltip": "Sets the Num Lock startup flag for the current user and the sign-in screen.",
            "requires_reboot": True,
            "min_build": None,
            "max_build": None,
            "ops": [
                ("HKEY_CURRENT_USER", "Control Panel\\Keyboard", "InitialKeyboardIndicators", 1, list("2147483650".encode("utf-16-le") + b"\x00\x00")),
                ("HKEY_USERS", ".DEFAULT\\Control Panel\\Keyboard", "InitialKeyboardIndicators", 1, list("2147483650".encode("utf-16-le") + b"\x00\x00")),
            ],
            "undo_ops": [
                ("HKEY_CURRENT_USER", "Control Panel\\Keyboard", "InitialKeyboardIndicators", 1, list("2147483648".encode("utf-16-le") + b"\x00\x00")),
                ("HKEY_USERS", ".DEFAULT\\Control Panel\\Keyboard", "InitialKeyboardIndicators", 1, list("2147483648".encode("utf-16-le") + b"\x00\x00")),
            ],
        },
        {
            "id": "DisableNumLock",
            "category": "Keyboard & Mouse",
            "label": label("DisableNumLock", "Label", "Disable Num Lock at startup"),
            "tooltip": "Clears the Num Lock startup flag for the current user and the sign-in screen.",
            "requires_reboot": True,
            "min_build": None,
            "max_build": None,
            "ops": [
                ("HKEY_CURRENT_USER", "Control Panel\\Keyboard", "InitialKeyboardIndicators", 1, list("2147483648".encode("utf-16-le") + b"\x00\x00")),
                ("HKEY_USERS", ".DEFAULT\\Control Panel\\Keyboard", "InitialKeyboardIndicators", 1, list("2147483648".encode("utf-16-le") + b"\x00\x00")),
            ],
            "undo_ops": [
                ("HKEY_CURRENT_USER", "Control Panel\\Keyboard", "InitialKeyboardIndicators", 1, list("2147483650".encode("utf-16-le") + b"\x00\x00")),
                ("HKEY_USERS", ".DEFAULT\\Control Panel\\Keyboard", "InitialKeyboardIndicators", 1, list("2147483650".encode("utf-16-le") + b"\x00\x00")),
            ],
        },
        {
            "id": "DisableWidgets",
            "category": "Taskbar",
            "label": label("DisableWidgets", "Label", "Disable widgets on the taskbar & lock screen"),
            "tooltip": "Hides the taskbar widgets button and disables the widgets/news policy. Widget app packages are not uninstalled by this action; use the Apps page for package removal.",
            "requires_reboot": False,
            "min_build": None,
            "max_build": None,
            "ops": [
                ("HKEY_CURRENT_USER", "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", "TaskbarDa", 4, list((0).to_bytes(4, "little"))),
                ("HKEY_CURRENT_USER", "Software\\Policies\\Microsoft\\Dsh", "AllowNewsAndInterests", 4, list((0).to_bytes(4, "little"))),
                ("HKEY_LOCAL_MACHINE", "SOFTWARE\\Policies\\Microsoft\\Dsh", "AllowNewsAndInterests", 4, list((0).to_bytes(4, "little"))),
            ],
            "undo_ops": [
                ("HKEY_CURRENT_USER", "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", "TaskbarDa", 4, list((1).to_bytes(4, "little"))),
            ],
        },
    ]
    for m in manual:
        if m["id"] in seen:
            continue
        generated.append(m)
        seen.add(m["id"])

    # Categories in upstream display order, filtered to those with features.
    used_categories = {g["category"] for g in generated}
    category_rows = [(c["Name"], c["CategoryId"]) for c in features_json["Categories"] if c["Name"] in used_categories]

    lines = [
        "//! Generated from Win11Debloat feature metadata (MIT, Raphire).",
        "//! Do not edit by hand; run scripts/generate-system-tweaks.py.",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub enum Hive {",
        "    Hkcu,",
        "    Hklm,",
        "    Hkcr,",
        "    Hku,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub enum TweakValue {",
        "    Delete,",
        "    Raw { vtype: u32, bytes: &'static [u8] },",
        "}",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct TweakOp {",
        "    pub hive: Hive,",
        "    pub path: &'static str,",
        "    pub name: &'static str,",
        "    pub value: TweakValue,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct TweakFeature {",
        "    pub id: &'static str,",
        "    pub category: &'static str,",
        "    pub label: &'static str,",
        "    pub tooltip: &'static str,",
        "    pub requires_reboot: bool,",
        "    pub min_build: Option<u32>,",
        "    pub max_build: Option<u32>,",
        "    pub ops: &'static [TweakOp],",
        "    pub undo_ops: &'static [TweakOp],",
        "}",
        "",
        f"pub const CATEGORIES: &[(&str, &str)] = &[",
    ]
    for name, cid in category_rows:
        lines.append(f'    ("{name}", "{cid}"),')
    lines.append("];")
    lines.append("")
    lines.append("pub const FEATURES: &[TweakFeature] = &[")
    for g in generated:
        ops = g["ops"]
        undo_ops = g["undo_ops"]
        if isinstance(ops, list) and ops and isinstance(ops[0], dict):
            pass
        lines.append("    TweakFeature {")
        lines.append(f'        id: {rstr(g["id"])},')
        lines.append(f'        category: {rstr(g["category"])},')
        lines.append(f'        label: {rstr(g["label"])},')
        lines.append(f'        tooltip: {rstr(g["tooltip"])},')
        lines.append(f'        requires_reboot: {"true" if g["requires_reboot"] else "false"},')
        lines.append(f'        min_build: {("Some(" + str(g["min_build"]) + ")") if g["min_build"] is not None else "None"},')
        lines.append(f'        max_build: {("Some(" + str(g["max_build"]) + ")") if g["max_build"] is not None else "None"},')
        lines.append("        ops: &[")
        if isinstance(ops, list) and ops and isinstance(ops[0], dict):
            lines.append(emit_ops([(o[0], o[1], o[2], o[3], o[4]) for o in ops], "            "))
        else:
            lines.append(emit_ops(ops, "            "))
        lines.append("        ],")
        lines.append("        undo_ops: &[")
        lines.append(emit_ops(undo_ops, "            "))
        lines.append("        ],")
        lines.append("    },")
    lines.append("];")
    lines.append("")
    out = Path(args.output)
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {out} with {len(generated)} features")


if __name__ == "__main__":
    main()
