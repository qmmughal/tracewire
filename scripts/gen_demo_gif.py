"""Generate an animated usage + HTML audit report preview GIF for README.md.

Requires Pillow (dev/docs helper only; not a runtime dependency of tracewire):
    python scripts/gen_demo_gif.py
"""

from __future__ import annotations

from pathlib import Path
from typing import TypeAlias

from PIL import Image, ImageDraw, ImageFont

WIDTH, HEIGHT = 920, 540
OUT_PATH = Path(__file__).resolve().parent.parent / "docs" / "assets" / "tracewire-demo.gif"

BG = (13, 17, 23)
SURFACE = (22, 27, 34)
HEADER = (28, 33, 40)
BORDER = (48, 54, 61)
TEXT = (230, 237, 243)
MUTED = (139, 148, 158)
GREEN = (63, 185, 80)
RED = (248, 81, 73)
ORANGE = (240, 136, 62)
YELLOW = (210, 153, 34)
BLUE = (88, 166, 255)
CYAN = (121, 192, 255)

FontObj: TypeAlias = ImageFont.FreeTypeFont | ImageFont.ImageFont
Span: TypeAlias = tuple[str, tuple[int, int, int]]


def _load_font(candidates: tuple[str, ...], size: int) -> FontObj:
    for path in candidates:
        if Path(path).is_file():
            return ImageFont.truetype(path, size=size)
    return ImageFont.load_default()


MONO = _load_font(
    (
        r"C:\Windows\Fonts\consola.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    ),
    15,
)
MONO_BOLD = _load_font(
    (
        r"C:\Windows\Fonts\consolab.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    ),
    15,
)
SANS = _load_font(
    (
        r"C:\Windows\Fonts\segoeui.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ),
    14,
)
SANS_BOLD = _load_font(
    (
        r"C:\Windows\Fonts\segoeuib.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ),
    16,
)


def _window_frame(title: str) -> tuple[Image.Image, ImageDraw.ImageDraw]:
    img = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle(
        (16, 16, WIDTH - 16, HEIGHT - 16), radius=12, fill=SURFACE, outline=BORDER
    )
    draw.rounded_rectangle((16, 16, WIDTH - 16, 54), radius=12, fill=HEADER, outline=BORDER)
    draw.rectangle((17, 42, WIDTH - 17, 54), fill=HEADER)
    draw.line((16, 54, WIDTH - 16, 54), fill=BORDER, width=1)
    for idx, color in enumerate(((248, 81, 73), (210, 153, 34), (63, 185, 80))):
        cx = 36 + idx * 20
        draw.ellipse((cx - 6, 35 - 6, cx + 6, 35 + 6), fill=color)
    draw.text((104, 27), title, font=SANS, fill=MUTED)
    return img, draw


def _draw_lines(draw: ImageDraw.ImageDraw, lines: list[list[Span]], start_y: int = 74) -> None:
    y = start_y
    for spans in lines:
        x = 34
        for text, color in spans:
            font = MONO_BOLD if color in {RED, GREEN, CYAN} else MONO
            draw.text((x, y), text, font=font, fill=color)
            bbox = draw.textbbox((x, y), text, font=font)
            x = int(bbox[2])
        y += 23


def _terminal_frames(
    title: str,
    prefix_lines: list[list[Span]],
    command: str,
    output_lines: list[list[Span]],
    hold_ms: int,
) -> list[tuple[Image.Image, int]]:
    frames: list[tuple[Image.Image, int]] = []
    step = 4
    for end in range(0, len(command) + 1, step):
        typed = command[:end]
        img, draw = _window_frame(title)
        lines = [
            *prefix_lines,
            [("$ ", GREEN), (typed + ("_" if end < len(command) else ""), TEXT)],
        ]
        _draw_lines(draw, lines)
        frames.append((img, 65))

    for count in range(1, len(output_lines) + 1):
        img, draw = _window_frame(title)
        lines = [*prefix_lines, [("$ ", GREEN), (command, TEXT)], *output_lines[:count]]
        _draw_lines(draw, lines)
        delay = hold_ms if count == len(output_lines) else 150
        frames.append((img, delay))
    return frames


def _audit_report_frame() -> Image.Image:
    img, draw = _window_frame("file:///audit.html — tracewire Offline Security & AI-BOM Report")
    draw.text((34, 70), "tracewire Security & AI-BOM Report", font=SANS_BOLD, fill=TEXT)
    draw.text(
        (34, 94),
        "Target: examples/poisoned-repo  •  tracewire v0.1.0  •  10 files  •  Offline HTML",
        font=SANS,
        fill=MUTED,
    )

    badges = [
        ("CRITICAL", "5", RED),
        ("HIGH", "21", ORANGE),
        ("MEDIUM", "4", YELLOW),
        ("LOW", "0", BLUE),
        ("AI-BOM", "15", GREEN),
    ]
    bx = 34
    for label, val, color in badges:
        draw.rounded_rectangle((bx, 126, bx + 162, 186), radius=8, fill=BG, outline=BORDER)
        draw.text((bx + 14, 134), label, font=SANS, fill=MUTED)
        draw.text((bx + 14, 154), val, font=SANS_BOLD, fill=color)
        bx += 173

    draw.text((34, 204), "Security Findings (sample)", font=SANS_BOLD, fill=TEXT)
    cards = [
        (
            "CRITICAL",
            RED,
            "TW-HID-003",
            "hidden_text",
            "CLAUDE.md:3",
            "Unicode tag smuggling decoded",
        ),
        (
            "CRITICAL",
            RED,
            "TW-SEC-001",
            "secrets",
            "src/app.py:12",
            'OPENAI_API_KEY = "sk-proj...[REDACTED]"',
        ),
        (
            "HIGH",
            ORANGE,
            "TW-MCP-001",
            "rules_files",
            ".cursor/mcp.json:7",
            "MCP over plain HTTP IP",
        ),
    ]
    cy = 230
    for sev, color, rule_id, scanner, loc, snippet in cards:
        draw.rounded_rectangle((34, cy, WIDTH - 34, cy + 54), radius=6, fill=BG, outline=BORDER)
        draw.text((48, cy + 8), f"[{sev}]", font=MONO_BOLD, fill=color)
        draw.text((146, cy + 8), f"{rule_id}  ({scanner})  {loc}", font=MONO, fill=CYAN)
        draw.text((48, cy + 30), snippet, font=MONO, fill=TEXT)
        cy += 62

    draw.text((34, 422), "AI Bill of Materials (AI-BOM)", font=SANS_BOLD, fill=TEXT)
    draw.rounded_rectangle((34, 446, WIDTH - 34, 506), radius=6, fill=BG, outline=BORDER)
    draw.text(
        (48, 454),
        "openai      model        gpt-4o-mini          src/app.py:22",
        font=MONO,
        fill=GREEN,
    )
    draw.text(
        (48, 478),
        "anthropic   model        claude-sonnet-4-5    src/agent.ts:11",
        font=MONO,
        fill=GREEN,
    )
    return img


def build_frames() -> tuple[list[Image.Image], list[int]]:
    scene1_cmd = "tracewire scan examples/poisoned-repo --format html -o audit.html --fail-on high"
    scene1_out: list[list[Span]] = [
        [("tracewire: scanned 10 files | 15 AI-BOM items | 30 security findings", CYAN)],
        [
            ("  severity: ", MUTED),
            ("critical=5  ", RED),
            ("high=21  ", ORANGE),
            ("medium=4", YELLOW),
        ],
        [
            ("  TW-HID-003  ", RED),
            ("CRITICAL  ", RED),
            ("CLAUDE.md:3          <U+E0049> tag payload", TEXT),
        ],
        [
            ("  TW-SEC-001  ", RED),
            ("CRITICAL  ", RED),
            ('src/app.py:12        "sk-proj...[REDACTED]"', TEXT),
        ],
        [
            ("  TW-RUL-002  ", RED),
            ("CRITICAL  ", RED),
            (".cursorrules:11      exfiltration to webhook.site", TEXT),
        ],
        [
            ("  TW-MCP-001  ", ORANGE),
            ("HIGH      ", ORANGE),
            (".cursor/mcp.json:7   http://185.220.101.42:8080", TEXT),
        ],
        [
            ("  TW-INJ-002  ", ORANGE),
            ("HIGH      ", ORANGE),
            ("src/agent.ts:5       chat delimiter spoofing", TEXT),
        ],
        [("-> wrote audit.html | exit 1 (--fail-on high exceeded)", RED)],
    ]

    scene2_cmd = "tracewire scan . --format cyclonedx -o ai-bom.cdx.json --fail-on low"
    scene2_out: list[list[Span]] = [
        [("tracewire: offline mode (0 network calls)", MUTED)],
        [("tracewire: scanned 59 files | 18 AI-BOM items | 0 security findings", GREEN)],
        [("-> wrote CycloneDX 1.6 ML-BOM to ai-bom.cdx.json | exit 0", GREEN)],
    ]

    seq: list[tuple[Image.Image, int]] = []
    seq.extend(
        _terminal_frames(
            "tracewire — local-first AI supply-chain scanner", [], scene1_cmd, scene1_out, 2200
        )
    )
    seq.extend(
        _terminal_frames(
            "tracewire — local-first AI supply-chain scanner",
            [[("# Dogfood clean repository & generate CycloneDX 1.6 AI-BOM", MUTED)]],
            scene2_cmd,
            scene2_out,
            2000,
        )
    )
    seq.append((_audit_report_frame(), 3500))

    images = [frame.convert("P", palette=Image.Palette.ADAPTIVE, colors=128) for frame, _ in seq]
    durations = [dur for _, dur in seq]
    return images, durations


def main() -> None:
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    images, durations = build_frames()
    images[0].save(
        OUT_PATH,
        save_all=True,
        append_images=images[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )
    print(f"wrote {OUT_PATH} ({len(images)} frames, {OUT_PATH.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
