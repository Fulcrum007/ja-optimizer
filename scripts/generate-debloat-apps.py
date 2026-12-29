"""Generate src/debloat_apps_data.rs from a Win11Debloat checkout."""
import json
from pathlib import Path
import argparse


def rstr(value):
    return json.dumps(value, ensure_ascii=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True)
    ap.add_argument("--output", default=str(Path(__file__).resolve().parent.parent / "src" / "debloat_apps_data.rs"))
    args = ap.parse_args()
    ref = Path(args.source)
    apps = json.loads((ref / "Config/Apps.json").read_text(encoding="utf-8-sig"))["Apps"]
    lang = json.loads((ref / "Config/Languages/en-US/Apps.json").read_text(encoding="utf-8-sig"))
    rows = []
    for app in apps:
        app_id = app.get("AppId")
        if not isinstance(app_id, str):
            continue
        if app.get("RemovalFunction") != "Remove-AppxApp":
            continue
        if app.get("Recommendation") not in ("safe", "optional"):
            continue
        info = lang.get(app_id, {})
        rows.append(
            {
                "id": app_id,
                "name": info.get("FriendlyName") or app_id,
                "description": info.get("Description", ""),
                "recommendation": app.get("Recommendation", "optional"),
                "selected_by_default": bool(app.get("SelectedByDefault")),
            }
        )
    lines = [
        "//! Generated from Win11Debloat app metadata (MIT, Raphire).",
        "//! Do not edit by hand; run scripts/generate-debloat-apps.py.",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct DebloatApp {",
        "    pub id: &'static str,",
        "    pub name: &'static str,",
        "    pub description: &'static str,",
        "    pub recommendation: &'static str,",
        "    pub selected_by_default: bool,",
        "}",
        "",
        "pub const APPS: &[DebloatApp] = &[",
    ]
    for row in rows:
        lines.append("    DebloatApp {")
        lines.append(f"        id: {rstr(row['id'])},")
        lines.append(f"        name: {rstr(row['name'])},")
        lines.append(f"        description: {rstr(row['description'])},")
        lines.append(f"        recommendation: {rstr(row['recommendation'])},")
        lines.append(f"        selected_by_default: {'true' if row['selected_by_default'] else 'false'},")
        lines.append("    },")
    lines.append("];")
    lines.append("")
    out = Path(args.output)
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {out} with {len(rows)} apps")


if __name__ == "__main__":
    main()
