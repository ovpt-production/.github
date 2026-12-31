#!/usr/bin/env python3
"""OVPT Global Frontend Pre-Commit & CI Mirror Guard (Mandat M330 / M327 Gate G8).

Zero-dependency (Python 3 stdlib only), fast (< 2s) ratchet guard enforcing 4 permanent
frontend protections across all 8 OVPT repositories (`ovpt-aifm`, `ovpt-hector`, `ovpt-dam`,
`ovpt-scribe`, `ai-guard`, `Unleash`, `ovtp-ops-console`, `ovtp-ops`):

  1. GUARD-TESTID     : Mandatory `data-testid` in strict `kebab-case`, zero PII/secrets,
                        and anti-silent-removal/rename on staged diffs.
  2. GUARD-RAW-HTML   : Zero native browser popups (`alert`/`confirm`/`prompt`), zero
                        archaic HTML tags/attrs, zero raw unstyled HTML form/table/dialog
                        bricks outside Design System primitives, zero static inline styles.
  3. GUARD-OVPT-COLORS: Zero hardcoded hex/rgb/hsl/oklch/named colors outside official
                        Direction 1 token files, plus Direction 1 canonical freeze
                        (`#0B0F14` Dark, `#F8FAFC` Light, `#0F172A` Encre Noire, `#E2FA66` Volt).
  4. GUARD-I18N       : Real key existence & leaf resolution across N locales (`fr`, `en`, ...),
                        anti-"truc moche" quality checks (empty, raw key, TODO/FIXME/NaN,
                        mojibake, broken/unbalanced placeholders, placeholder syntax+name
                        parity, double-escaped entities, raw HTML tags), full N-locale
                        key/structure parity, zero FR/EN ternaries, and zero hardcoded JSX text.

Safety invariants:
  - Strictly ignores `nubi` repositories (path, git-common-dir, or any remote) & non-OVPT repos.
  - Never touches Read-Only archives (`10-contre-audit/`, `astra-63-*`, etc.).
  - Never blocks automatic merges/rebases/cherry-picks (`MERGE_HEAD`, `REBASE_HEAD`, ...).
  - Returns immediately (< 50ms) when zero frontend or locale files are staged.
  - Auditable escape hatch only (inside comments): `ovpt-front-guard-allow: <rule-id> <reason>`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Constants, Repo Scope & Calibration Tables (Phase 1 — 8/8 OVPT Repos)
# ---------------------------------------------------------------------------

OVPT_REPO_NAMES = frozenset({
    "ovpt-aifm",
    "ovpt-hector",
    "ovpt-dam",
    "ovpt-scribe",
    "ai-guard",
    "unleash",
    "ovtp-ops-console",
    "ovtp-ops",
})

RO_ARCHIVE_PREFIXES = (
    "10-contre-audit/",
    "astra-63-",
    "archives-zips-sealed/",
    "m309-r2-reports/",
    "archives-ro-m326-pre-purge/",
)

IGNORED_PATH_PARTS = frozenset({
    "node_modules",
    "dist",
    "build",
    "target",
    ".next",
    "coverage",
    "storybook-static",
    "vendor",
    "third_party",
    "__pycache__",
    ".git",
})

IGNORED_SUBPATHS = (
    "encyclopedie/site/",
    "docs/compliance/",
    "docs/evidence/",
)

FRONT_CODE_EXTS = frozenset({".tsx", ".jsx", ".ts", ".js", ".mjs", ".cjs"})
FRONT_MARKUP_EXTS = frozenset({".tsx", ".jsx", ".html", ".ftl"})
FRONT_STYLE_EXTS = frozenset({".css", ".scss"})
FRONT_ALL_EXTS = FRONT_CODE_EXTS | FRONT_STYLE_EXTS | frozenset({".html", ".ftl"})

NON_UI_SCRIPT_PREFIXES = (
    "scripts/",
    "tools/",
    ".github/",
    "dev/",
    "k8s/",
    "infra/",
    "deploy/",
    "vps-demo/gate/",
    "vps-demo/log-shipper/",
    "vps-demo/grafana/",
    "vps-demo/scripts/",
    "vps-demo/fail2ban/",
    "vps-demo/loki/",
)

TEST_FILE_RE = re.compile(
    r"(?:^|/)(?:__tests__|__mocks__|tests|e2e|playwright|fixtures|mocks)/"
    r"|\.(?:test|spec|interaction|stories|contract)\.[a-z0-9]+$"
    r"|(?:^|/)(?:vite|vitest|playwright|eslint|postcss|babel|jest|rollup|webpack|tailwind)\.config\.[a-z0-9]+$"
    r"|(?:^|/)check-design-tokens\.[a-z0-9]+$",
    re.IGNORECASE,
)

DS_PRIMITIVE_PATH_RE = re.compile(
    r"(?:^|/)(?:components/ui|src/ui|primitives|design-system/ovpt-v2)/"
    r"|(?:^|/)(?:AssetCombobox|ConfirmDialog|ActionMenu|FilterableSelect|ModelCombobox|"
    r"Overlays|AuthGate|RadixControls|RadixPrimitives|Combobox|Dialog|Toast|ToastProvider|"
    r"Button|Input|Select|Checkbox|ToggleSwitch|ui)\.(?:tsx|jsx)$",
    re.IGNORECASE,
)

TOKEN_FILE_RE = re.compile(
    r"(?:^|/)(?:tokens|globals|ovpt-v2-login)\.(?:css|scss)$"
    r"|(?:^|/)ovpt-v2/tokens\.(?:css|scss)$"
    r"|(?:^|/)src/api/ui_proxy/launch\.css$"
    r"|(?:^|/)tailwind\.config\.[a-z0-9]+$",
    re.IGNORECASE,
)

STANDALONE_THEME_HTML_RE = re.compile(
    r"(?:^|/)(?:vps-demo/site/[^/]+\.html|design-system/ovpt-v2/auth-gate/auth-gate\.html|"
    r"keycloak/themes/ovpt-v2/login/[^/]+\.ftl)$",
    re.IGNORECASE,
)

LOCALE_JSON_RE = re.compile(r"^(?P<code>[a-z]{2}(?:-[A-Za-z]{2})?)\.json$")
LOCALE_PROPS_RE = re.compile(r"^messages_(?P<code>[a-z]{2}(?:_[A-Za-z]{2})?)\.properties$")

# Granular escape-hatch rule scopes: parent tokens allow whole guard; sub-tokens allow ONLY their sub-rule
ALLOW_RULE_SCOPES: dict[str, set[str]] = {
    "guard-testid": {"GUARD-TESTID", "testid-missing", "testid-format", "testid-rename"},
    "testid": {"GUARD-TESTID", "testid-missing", "testid-format"},
    "testid-missing": {"testid-missing"},
    "testid-format": {"testid-format"},
    "testid-rename": {"testid-rename"},
    "guard-raw-html": {"GUARD-RAW-HTML"},
    "raw-html": {"GUARD-RAW-HTML"},
    "guard-ovpt-colors": {"GUARD-OVPT-COLORS", "ovpt-tokens"},
    "ovpt-colors": {"GUARD-OVPT-COLORS"},
    "ovpt-tokens": {"ovpt-tokens"},
    "guard-i18n": {"GUARD-I18N", "i18n-key", "i18n-quality", "i18n-parity", "i18n-ternary", "i18n-text"},
    "i18n": {"GUARD-I18N", "i18n-key", "i18n-quality", "i18n-parity", "i18n-ternary", "i18n-text"},
    "i18n-key": {"i18n-key"},
    "i18n-quality": {"i18n-quality"},
    "i18n-parity": {"i18n-parity"},
    "i18n-ternary": {"i18n-ternary"},
    "i18n-text": {"i18n-text"},
}

COMMENT_ALLOW_RE = re.compile(
    r"(?://|/\*|\{/\*|<!--|#|!)\s*ovpt-front-guard-allow\s*:\s*([A-Za-z0-9_-]+)(.*)",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Guard 1 — GUARD-TESTID Constants
# ---------------------------------------------------------------------------

NATIVE_INTERACTIVE_TAGS = frozenset({"button", "a", "input", "textarea", "select", "form"})
INTERACTIVE_ARIA_ROLES = frozenset({
    "button",
    "tab",
    "menuitem",
    "switch",
    "checkbox",
    "combobox",
    "dialog",
    "alertdialog",
    "radio",
    "slider",
})

DS_COMPONENTS_REQUIRING_TESTID: dict[str, tuple[str, ...]] = {
    "Button": ("data-testid", "testId", "dataTestId"),
    "CopyIdButton": ("data-testid", "testId", "dataTestId"),
    "ActionMenu": ("data-testid", "testId", "dataTestId"),
    "ActionOverflowMenu": ("data-testid", "testId", "dataTestId"),
    "Input": ("data-testid", "testId", "dataTestId"),
    "Select": ("data-testid", "testId", "dataTestId"),
    "Combobox": ("data-testid", "testId", "dataTestId"),
    "FilterableSelect": ("data-testid", "testId", "dataTestId"),
    "ModelCombobox": ("data-testid", "testId", "dataTestId"),
    "AssetCombobox": ("data-testid", "testId", "dataTestId"),
    "ToggleSwitch": ("data-testid", "testId", "dataTestId"),
    "ChipListEditor": ("data-testid", "testId", "dataTestId"),
    "ModalDialog": ("data-testid", "testId", "dataTestId"),
    "ConfirmDialog": ("data-testid", "testId", "dataTestId"),
    "SlideOverDrawer": ("data-testid", "testId", "dataTestId"),
    "InspectionDrawer": ("data-testid", "testId", "dataTestId"),
    "TechDetailsDrawer": ("data-testid", "testId", "dataTestId"),
    "StructuredDetailModal": ("data-testid", "testId", "dataTestId"),
    "StructuredInspectorModal": ("data-testid", "testId", "dataTestId"),
    "AlertBanner": ("data-testid", "testId", "dataTestId"),
    "Notice": ("data-testid", "testId", "dataTestId"),
    "EmptyState": ("data-testid", "testId", "dataTestId"),
    "PanelSkeleton": ("data-testid", "testId", "dataTestId"),
    "TechnicalDetails": ("data-testid", "toggleTestId", "testId", "dataTestId"),
    "WizardStepper": ("data-testid", "testIdPrefix", "testId", "dataTestId"),
}

TESTID_ATTR_NAMES = ("data-testid", "testId", "dataTestId", "toggleTestId", "testIdPrefix")
KEBAB_TESTID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)+$")
PII_SECRET_IN_TESTID_RE = re.compile(
    r"(?:@"
    r"|\$\{[^}]*(?:email|e_mail|mail|passwd|password|secret|token|jwt|apikey|api_key|bearer|ssn|iban|phone)[^}]*\}"
    r"|\beyJ[A-Za-z0-9_-]{10,}"
    r"|\bsk-(?:proj|svcacct|admin|or-v1|ant|live)-[A-Za-z0-9_-]{8,}"
    r"|\bgh[pousr]_[A-Za-z0-9]{10,}"
    r"|\bhv[bsr]\.[A-Za-z0-9_-]{10,}"
    r"|\bbearer[-_][A-Za-z0-9]{8,}"
    r"|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b)",
    re.IGNORECASE,
)
PII_EXPR_IDENT_RE = re.compile(
    r"\b(?:email|e_mail|mail|passwd|password|secret|token|jwt|apikey|api_key|bearer|ssn|iban|phone)\b",
    re.IGNORECASE,
)
STATIC_TESTID_EXTRACT_RE = re.compile(
    r"""\b(?:data-testid|testId|dataTestId)\s*=\s*(?:\{\s*)?(['"])([^'"`{}]+)\1"""
)

# ---------------------------------------------------------------------------
# Guard 2 — GUARD-RAW-HTML Constants
# ---------------------------------------------------------------------------

NATIVE_POPUP_RE = re.compile(
    r"(?<![A-Za-z0-9_$.])(?:(?:window|globalThis|self)\s*\.\s*)?\b(alert|confirm|prompt)\s*\("
)
POPUP_DECL_RE = re.compile(
    r"(?:\b(?:function|class|const|let|var|async|get|set|export|interface|type|public|private|protected)\s+(?:alert|confirm|prompt)\s*\("
    r"|^\s*(?:readonly\s+)?(?:alert|confirm|prompt)\s*\([^)]*:\s*[A-Za-z])"
)
ARCHAIC_TAGS = frozenset({
    "font",
    "center",
    "marquee",
    "blink",
    "strike",
    "big",
    "tt",
    "frame",
    "frameset",
    "basefont",
})
LEGACY_HTML_ATTRS = frozenset({"bgcolor", "align", "valign", "cellpadding", "cellspacing", "border"})
RAW_INPUT_TYPES = frozenset({
    "file",
    "checkbox",
    "radio",
    "date",
    "datetime-local",
    "time",
    "month",
    "week",
    "range",
    "color",
})
RAW_BRICK_TAGS = frozenset({
    "select",
    "details",
    "summary",
    "dialog",
    "fieldset",
    "legend",
    "meter",
    "progress",
    "hr",
})
HIDDEN_FILE_INPUT_RE = re.compile(
    r"\b(?:sr-only|visually-hidden|ovpt-sr-only|hidden)\b"
    r"|display\s*:\s*['\"]?none['\"]?"
    r"|tabIndex\s*=\s*\{\s*-1\s*\}"
    r"|aria-hidden\s*=\s*['\"]true['\"]",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Guard 3 — GUARD-OVPT-COLORS Constants (Direction 1 Freeze)
# ---------------------------------------------------------------------------

CSS_NAMED_COLORS = frozenset({
    "aliceblue", "antiquewhite", "aqua", "aquamarine", "azure", "beige", "bisque", "black",
    "blanchedalmond", "blue", "blueviolet", "brown", "burlywood", "cadetblue", "chartreuse",
    "chocolate", "coral", "cornflowerblue", "cornsilk", "crimson", "cyan", "darkblue", "darkcyan",
    "darkgoldenrod", "darkgray", "darkgreen", "darkgrey", "darkkhaki", "darkmagenta",
    "darkolivegreen", "darkorange", "darkorchid", "darkred", "darksalmon", "darkseagreen",
    "darkslateblue", "darkslategray", "darkslategrey", "darkturquoise", "darkviolet", "deeppink",
    "deepskyblue", "dimgray", "dimgrey", "dodgerblue", "firebrick", "floralwhite", "forestgreen",
    "fuchsia", "gainsboro", "ghostwhite", "gold", "goldenrod", "gray", "green", "greenyellow",
    "grey", "honeydew", "hotpink", "indianred", "indigo", "ivory", "khaki", "lavender",
    "lavenderblush", "lawngreen", "lemonchiffon", "lightblue", "lightcoral", "lightcyan",
    "lightgoldenrodyellow", "lightgray", "lightgreen", "lightgrey", "lightpink", "lightsalmon",
    "lightseagreen", "lightskyblue", "lightslategray", "lightslategrey", "lightsteelblue",
    "lightyellow", "lime", "limegreen", "linen", "magenta", "maroon", "mediumaquamarine",
    "mediumblue", "mediumorchid", "mediumpurple", "mediumseagreen", "mediumslateblue",
    "mediumspringgreen", "mediumturquoise", "mediumvioletred", "midnightblue", "mintcream",
    "mistyrose", "moccasin", "navajowhite", "navy", "oldlace", "olive", "olivedrab", "orange",
    "orangered", "orchid", "palegoldenrod", "palegreen", "paleturquoise", "palevioletred",
    "papayawhip", "peachpuff", "peru", "pink", "plum", "powderblue", "purple", "rebeccapurple",
    "red", "rosybrown", "royalblue", "saddlebrown", "salmon", "sandybrown", "seagreen", "seashell",
    "sienna", "silver", "skyblue", "slateblue", "slategray", "slategrey", "snow", "springgreen",
    "steelblue", "tan", "teal", "thistle", "tomato", "turquoise", "violet", "wheat", "white",
    "whitesmoke", "yellow", "yellowgreen",
})

ALLOWED_CSS_COLOR_KEYWORDS = frozenset({
    "transparent", "currentcolor", "inherit", "initial", "unset", "revert", "revert-layer", "none", "auto",
})

TAILWIND_ARB_COLOR_RE = re.compile(
    r"\b(?:bg|text|border|fill|stroke|ring|outline|from|via|to|decoration|accent|caret|shadow|divide)"
    r"-\[\s*(#[0-9a-fA-F]{3,8}|(?:rgba?|hsla?|oklch|oklab|lab|lch|hwb)\([^]]+\))\s*\]"
)
HEX_6_8_RE = re.compile(r"(?<![A-Za-z0-9_&/])#([0-9a-fA-F]{6}(?:[0-9a-fA-F]{2})?)(?![A-Za-z0-9_-])")
HEX_3_4_COLOR_CTX_RE = re.compile(
    r"(?::\s*|color\s*[:=]\s*['\"]?|background(?:-color|Color)?\s*[:=]\s*['\"]?|"
    r"border(?:-[a-z]+)?(?:-color|Color)?\s*[:=]\s*['\"]?|fill\s*[:=]\s*['\"]?|stroke\s*[:=]\s*['\"]?|"
    r"outline(?:-color)?\s*[:=]\s*['\"]?|box-shadow\s*[:=][^;\n]*|['\"])"
    r"#([0-9a-fA-F]{3,4})(?![A-Za-z0-9_-])"
)
COLOR_FUNC_RE = re.compile(r"\b(rgba?|hsla?|oklch|oklab|lab|lch|hwb)\s*\(([^)]*)\)", re.IGNORECASE)
CSS_COLOR_PROP_RE = re.compile(
    r"(?:^|[;{,\s])(?P<prop>color|background(?:-color|Color)?|border(?:-(?:top|right|bottom|left))?(?:-color|Color)?|"
    r"outline(?:-color|Color)?|box-shadow|boxShadow|fill|stroke|caret-color|accent-color|text-decoration-color|stop-color|stopColor)"
    r"\s*[:=]\s*(?P<val>[^;}\n]+)",
    re.IGNORECASE,
)
INLINE_COLOR_PROP_RE = re.compile(
    r"""(?:^|[;{,\s])(?P<prop>color|background(?:-color|Color)?|border(?:-(?:top|right|bottom|left))?(?:-color|Color)?|"""
    r"""outline(?:-color|Color)?|box-shadow|boxShadow|fill|stroke|caret-color|accent-color|text-decoration-color|stop-color|stopColor)"""
    r"""\s*[:=]\s*(?:\{\s*)?(['"])(?P<val>[^'"`\n]+)\2""",
    re.IGNORECASE,
)
CSS_VAR_DECL_RE = re.compile(r"^\s*(--[A-Za-z0-9_-]+)\s*:\s*([^;]+);?")

FROZEN_LIGHT_TOKENS: dict[str, set[str]] = {
    "--ovpt-canvas": {"#f8fafc"},
    "--ovpt-bg": {"#f8fafc"},
    "--ovpt-text-primary": {"#0f172a"},
    "--ovpt-text": {"#0f172a"},
    "--ovpt-accent": {"#0f172a"},
    "--ovpt-cta-bg": {"#0f172a"},
    "--ovpt-brand-volt": {"#e2fa66"},
    "--ovpt-volt": {"#e2fa66"},
}
FROZEN_DARK_TOKENS: dict[str, set[str]] = {
    "--ovpt-canvas": {"#0b0f14"},
    "--ovpt-bg": {"#0b0f14"},
    "--ovpt-text-primary": {"#f8fafc"},
    "--ovpt-text": {"#f8fafc"},
    "--ovpt-accent": {"#e2fa66"},
    "--ovpt-cta-bg": {"#e2fa66"},
    "--ovpt-brand-volt": {"#e2fa66"},
    "--ovpt-volt": {"#e2fa66"},
}

# ---------------------------------------------------------------------------
# Guard 4 — GUARD-I18N Constants
# ---------------------------------------------------------------------------

I18N_BOOTSTRAP_FILE_RE = re.compile(
    r"(?:^|/)(?:i18n/(?:index|ovptLocaleCookie|format|formatters|LanguageSwitcher)\.[a-z]+|"
    r"i18n/[^/]+/index\.[a-z]+|ovptLocaleCookie\.[a-z]+|LanguageSwitcher\.[a-z]+|AuthGate\.tsx)$",
    re.IGNORECASE,
)

TRANS_CALL_1ARG_RE = re.compile(
    r"(?<![A-Za-z0-9_.$])(?P<fn>t|tr|tm|tc|ti|i18n\.t)\s*\(\s*(['\"])(?P<key>[^'\"`{}\n]+)\2",
    re.S,
)
TRANS_CALL_TRANSLATE_START_RE = re.compile(
    r"(?<![A-Za-z0-9_.$])(?P<fn>translate|translateCore|translateCloud|translateInsights|"
    r"translateModels|translateMessage)\s*\("
)
FORMAT_MSG_RE = re.compile(
    r"\bformatMessage\s*\(\s*\{[^}]*\bid\s*:\s*(['\"])(?P<key>[^'\"`{}\n]+)\1",
    re.S,
)
DATA_I18N_ATTR_RE = re.compile(
    r"""\bdata-i18n(?:-[a-z]+)?\s*=\s*(['"])(?P<key>[^'"`{}\s]+)\1"""
)
SCOPED_TR_RE = re.compile(
    r"(?:\b(?:const|let|var)\s+(?P<alias>[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*"
    r"(?:useCallback\s*\(\s*)?"
    r"(?:\([^)]*\)\s*=>\s*(?:translate[A-Za-z]*|t)\s*\([^`]*`(?P<pfx1>[A-Za-z0-9_.-]+)\.\$\{[^}]+\}`"
    r"|(?:createScopedT|useScopedT|useTranslation)\s*\(\s*(['\"])(?P<pfx2>[A-Za-z0-9_.-]+)\3)"
    r"|\bfunction\s+(?P<alias2>[A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)\s*\{\s*return\s+(?:translate[A-Za-z]*|t)\s*\([^`]*`(?P<pfx3>[A-Za-z0-9_.-]+)\.\$\{[^}]+\}`)",
    re.S,
)

# Case-sensitive uppercase dev markers (so Spanish "todo" in es.json passes!) + case-insensitive Lorem Ipsum
UGLY_DEV_MARKERS_CS_RE = re.compile(
    r"(?:\b(?:TODO|FIXME|TBD|WIP|XXX|MISSING_TRANSLATION|undefined|NaN)\b|\?\?\?|\[object Object\])"
)
UGLY_LOREM_RE = re.compile(r"\bLOREM\s+IPSUM\b", re.IGNORECASE)
MOJIBAKE_RE = re.compile(
    r"(?:\ufffd|Ã[©¨ª«\xa0¢¤§®¯´¶¹»¼‰ˆ€]|â€[™˜œ\x9d–—¦]|Â[«»·\xa0])"
)
DOUBLE_ESCAPED_ENTITY_RE = re.compile(
    r"&amp;(?:nbsp|eacute|egrave|agrave|ccedil|rsquo|lsquo|ldquo|rdquo|mdash|ndash|laquo|raquo|hellip|lt|gt|quot|amp|#\d+|#x[0-9a-f]+);",
    re.IGNORECASE,
)
RAW_HTML_IN_I18N_RE = re.compile(
    r"<\s*(?:script|iframe|object|embed|style|div|table|form|input|select|textarea)\b",
    re.IGNORECASE,
)
DOTTED_RAW_KEY_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z0-9_-]+){2,}$")
KNOWN_DOTTED_NON_KEYS = (
    ".fr", ".com", ".org", ".io", ".net", ".arpa", ".local", ".json", ".yaml", ".yml",
    ".toml", ".env", ".txt", ".csv", ".pdf", ".md", ".tsx", ".ts", ".rs", ".py", ".sh",
)
SHORT_UNIVERSAL_WORDS = frozenset({
    "ok", "id", "api", "url", "uri", "dam", "sso", "mfa", "jwt", "tls", "dns", "cpu", "ram",
    "gpu", "llm", "rag", "ocr", "sla", "slo", "logs", "admin", "total", "date", "type",
    "status", "port", "host", "model", "token", "theme", "mode", "email", "logo", "role",
    "roles", "code", "nom", "name", "tag", "tags", "info", "debug", "error", "warn", "note",
    "notes", "menu", "tab", "tabs", "json", "yaml", "csv", "pdf", "html", "css", "sql",
    "client", "clients", "session", "sessions", "version", "versions", "action", "actions",
    "description", "configuration", "notifications", "permissions", "documentation",
    "console", "workspace", "workspaces", "pipeline", "pipelines", "webhook", "webhooks",
    "prompt", "prompts", "proxy", "cache", "quota", "quotas", "audit", "alert", "alerts",
    "metrics", "options", "source", "sources", "target", "targets", "format", "export",
    "import", "filter", "filters", "label", "labels", "badge", "detail", "details", "global",
})

TRIPLE_BRACE_PH_RE = re.compile(r"\{\{\{[^{}]*\}\}\}")
DOUBLE_BRACE_PH_RE = re.compile(r"(?<!\{)\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}(?!\})")
PERCENT_BRACE_PH_RE = re.compile(r"%\{\s*([A-Za-z0-9_.-]+)\s*\}")
SINGLE_BRACE_PH_RE = re.compile(r"(?<![{%])\{\s*([A-Za-z0-9_.-]+)\s*\}(?!\})")
EMPTY_BRACE_PH_RE = re.compile(r"(?:\{\{\s*\}\}|%\{\s*\}|(?<!\{)\{\s*\}(?!\}))")

FR_EN_TERNARY_RE = re.compile(
    r"(?:\b(?:locale|lang|language|activeLocale|currentLocale|appLanguage|uiLocale|i18n\.language)"
    r"\s*(?:(?:===?|!==?)\s*['\"](?:fr|en)['\"]|\.\s*startsWith\s*\(\s*['\"](?:fr|en)['\"]\s*\))\s*\?"
    r"|\b(?:isFr|isFrench|isEn|isEnglish)\s*\?)",
)
LANG_CODE_ONLY_TERNARY_RE = re.compile(
    r"\?\s*['\"](?:fr|en)['\"]\s*:\s*['\"](?:fr|en)['\"]"
)

HTML_ENTITY_RE = re.compile(r"&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]+);")

ALLOWED_LITERAL_TEXT_TOKENS = frozenset({
    "ovpt", "aifm", "hector", "dam", "scribe", "ai-guard", "aiguard", "unleash", "ops",
    "console", "identity", "keycloak", "openbao", "grafana", "loki", "prometheus", "docker",
    "kubernetes", "k8s", "github", "postgresql", "postgres", "sqlite", "mysql", "redis",
    "minio", "caddy", "talos", "omni", "truenas", "playwright", "vitest", "rust", "python",
    "typescript", "react", "vite", "radix", "tailwind", "volt", "s3", "oidc", "sso", "jwt",
    "mfa", "rbac", "tls", "mtls", "dns", "ip", "ipv4", "ipv6", "http", "https", "grpc",
    "sse", "ws", "wss", "api", "url", "uri", "uuid", "id", "json", "yaml", "toml", "csv",
    "pdf", "xml", "html", "css", "sql", "cli", "sdk", "mcp", "llm", "rag", "ocr", "sla",
    "slo", "wcag", "aa", "aaa", "ok", "n/a", "fr", "en", "de", "es", "it", "pt", "nl", "ja",
    "français", "francais", "english", "deutsch", "español", "espanol", "italiano", "português",
    "ms", "s", "min", "h", "px", "rem", "em", "kb", "mb", "gb", "tb", "kib", "mib", "gib",
    "tib", "hz", "fps", "utc", "cet", "cest", "iso", "ctrl", "cmd", "alt", "shift", "esc",
    "enter", "tab", "space", "home", "end", "f5", "dev", "qa", "prod", "ga", "beta", "alpha",
    "v1", "v2", "v3", "sha", "sha-256", "sha256", "sha-40", "cve", "sbom", "cosign", "oci",
    "cpu", "ram", "gpu", "vram", "ssd", "nas", "vps", "vpn", "lan", "wan", "cidr",
})

VISIBLE_UI_ATTRS = frozenset({"placeholder", "title", "aria-label", "alt"})

# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Violation:
    file: str
    line: int
    rule: str
    message: str
    fix_hint: str

    def format_fr(self) -> str:
        return (
            f"  - [{self.rule}] {self.file}:{self.line} — {self.message}\n"
            f"    Correction : {self.fix_hint}"
        )


@dataclass
class FileDiff:
    path: str
    added_lines: dict[int, str]
    removed_lines: list[tuple[int, str]]


@dataclass
class OpeningTag:
    name: str
    start_line: int
    end_line: int
    attrs_raw: str
    is_self_closing: bool
    end_offset: int
    attrs: dict[str, tuple[str, str]] = field(default_factory=dict)


@dataclass
class LocaleCatalog:
    group_dir: str
    kind: str  # "json" | "properties" | "inline-html"
    locales: dict[str, str]  # code -> relative file path
    leaves: dict[str, dict[str, Any]]  # code -> {key: leaf_value}
    branches: dict[str, set[str]]  # code -> set of intermediate object key paths
    key_lines: dict[str, dict[str, int]]  # code -> {key: 1-based line number}


# ---------------------------------------------------------------------------
# Git & Scope Helpers (Hardened against color.diff / quotePath / noprefix)
# ---------------------------------------------------------------------------

GIT_SAFE_CONFIG = (
    "-c", "color.diff=false",
    "-c", "color.ui=false",
    "-c", "core.quotePath=false",
    "-c", "diff.noprefix=false",
)


def run_git(repo_root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *GIT_SAFE_CONFIG, "-C", str(repo_root), *args],
        text=True,
        errors="replace",
        capture_output=True,
    )


def resolve_repo_root(explicit: str | None = None) -> Path | None:
    if explicit:
        return Path(explicit).resolve()
    proc = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    return Path(proc.stdout.strip()).resolve()


def _path_has_nubi(path: Path) -> bool:
    for part in path.parts:
        low = part.lower()
        if low == "nubi" or low.startswith(("nubi-", "nubi_")):
            return True
    return False


def is_nubi_repo(repo_root: Path) -> bool:
    """Strict isolation: NEVER read or block any `nubi` repository (path, common-dir, or any remote)."""
    if _path_has_nubi(repo_root):
        return True
    common = run_git(repo_root, "rev-parse", "--path-format=absolute", "--git-common-dir")
    if common.returncode == 0 and common.stdout.strip():
        if _path_has_nubi(Path(common.stdout.strip())):
            return True
    remotes = run_git(repo_root, "remote", "-v")
    if remotes.returncode == 0:
        for line in remotes.stdout.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            url = parts[1].strip().lower().rstrip("/")
            repo_name = url.rsplit("/", 1)[-1].rsplit(":", 1)[-1].removesuffix(".git")
            if repo_name == "nubi" or repo_name.startswith(("nubi-", "nubi_")):
                return True
            if "/nubi" in url or ":nubi" in url:
                return True
    return False


def is_ovpt_repo(repo_root: Path) -> bool:
    if is_nubi_repo(repo_root):
        return False
    if os.environ.get("OVPT_FRONT_GUARD_FORCE") == "1":
        return True
    proc = run_git(repo_root, "remote", "get-url", "origin")
    if proc.returncode == 0 and proc.stdout.strip():
        url = proc.stdout.strip().lower().rstrip("/")
        return "ovpt-production/" in url or "ovpt-production:" in url
    # Only fall back to folder name if no `origin` remote is configured
    return repo_root.name.lower() in OVPT_REPO_NAMES


def is_merge_or_rebase_in_progress(repo_root: Path) -> bool:
    proc = run_git(repo_root, "rev-parse", "--git-dir")
    if proc.returncode != 0 or not proc.stdout.strip():
        return False
    raw = Path(proc.stdout.strip())
    git_dir = raw if raw.is_absolute() else (repo_root / raw)
    return any(
        (git_dir / marker).exists()
        for marker in ("MERGE_HEAD", "REBASE_HEAD", "CHERRY_PICK_HEAD", "rebase-merge", "rebase-apply")
    )


def normalize_rel(path: str) -> str:
    norm = path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def is_ignored_path(rel_path: str) -> bool:
    norm = normalize_rel(rel_path)
    low = norm.lower()
    if any(low.startswith(p) or f"/{p}" in low for p in RO_ARCHIVE_PREFIXES):
        return True
    if any(sub in low for sub in IGNORED_SUBPATHS):
        return True
    parts = norm.split("/")
    if any(p in IGNORED_PATH_PARTS for p in parts[:-1]):
        return True
    base = parts[-1].lower()
    if base.endswith((".min.js", ".min.css", ".d.ts", ".map")) or base in {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
    }:
        return True
    return False


def is_test_or_config_file(rel_path: str) -> bool:
    return bool(TEST_FILE_RE.search(normalize_rel(rel_path)))


def is_locale_file(rel_path: str) -> bool:
    norm = normalize_rel(rel_path)
    p = Path(norm)
    name = p.name
    if LOCALE_PROPS_RE.match(name):
        return True
    if LOCALE_JSON_RE.match(name):
        low = norm.lower()
        if any(k in low for k in ("locale", "i18n", "translation", "messages")):
            return True
    return False


def is_front_file(rel_path: str) -> bool:
    norm = normalize_rel(rel_path)
    if is_ignored_path(norm):
        return False
    if is_locale_file(norm):
        return True
    ext = Path(norm).suffix.lower()
    if ext not in FRONT_ALL_EXTS:
        return False
    low = norm.lower()
    if any(low.startswith(p) for p in NON_UI_SCRIPT_PREFIXES):
        return False
    return True


def is_ds_primitive_file(rel_path: str) -> bool:
    return bool(DS_PRIMITIVE_PATH_RE.search(normalize_rel(rel_path)))


def is_token_file(rel_path: str) -> bool:
    return bool(TOKEN_FILE_RE.search(normalize_rel(rel_path)))


def is_standalone_theme_html(rel_path: str) -> bool:
    return bool(STANDALONE_THEME_HTML_RE.search(normalize_rel(rel_path)))


def parse_unified_diff(diff_text: str) -> dict[str, FileDiff]:
    diffs: dict[str, FileDiff] = {}
    cur_file: str | None = None
    new_line = 0
    old_line = 0
    hunk_re = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            cur_file = normalize_rel(line[6:])
            diffs.setdefault(cur_file, FileDiff(path=cur_file, added_lines={}, removed_lines=[]))
            continue
        if line.startswith("--- ") or line.startswith("diff --git "):
            continue
        if cur_file is None:
            continue
        hm = hunk_re.match(line)
        if hm:
            old_line = int(hm.group(1))
            new_line = int(hm.group(2))
            continue
        if line.startswith("+"):
            diffs[cur_file].added_lines[new_line] = line[1:]
            new_line += 1
        elif line.startswith("-"):
            diffs[cur_file].removed_lines.append((old_line, line[1:]))
            old_line += 1
        elif line.startswith(" "):
            old_line += 1
            new_line += 1
    return diffs


# ---------------------------------------------------------------------------
# Escape Hatch Parser (Comment-Scoped, First-Closer Bounded, Granular)
# ---------------------------------------------------------------------------


def parse_escape_hatches(
    rel_path: str, content: str, checked_lines: set[int] | None
) -> tuple[dict[int, set[str]], list[Violation]]:
    """Parse `ovpt-front-guard-allow: <rule-id> <reason>` inside comments only.

    Slices the justification strictly BEFORE the first comment closer (`*/}`, `*/`, `-->`)
    so code on the same line can NEVER masquerade as a justification.
    """
    allowed: dict[int, set[str]] = defaultdict(set)
    violations: list[Violation] = []

    for lineno, raw in enumerate(content.splitlines(), start=1):
        if "ovpt-front-guard-allow" not in raw.lower():
            continue
        m = COMMENT_ALLOW_RE.search(raw)
        if not m:
            if checked_lines is None or lineno in checked_lines:
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="GUARD-ALLOW-INVALID",
                        message="Annotation `ovpt-front-guard-allow` malformée (doit être dans un commentaire avec un `<rule-id>`).",
                        fix_hint="Format requis : `// ovpt-front-guard-allow: <rule-id> <justification non vide>`.",
                    )
                )
            continue
        rule_tok = m.group(1).strip().lower()
        rest = m.group(2)
        # Cut strictly at the FIRST comment closer (`*/}`, `*/`, `-->`, `--!>`) on this line
        closer_m = re.search(r"(?:\*/\s*\}|\*/|--!?>)", rest)
        if closer_m:
            rest = rest[: closer_m.start()]
        rest_clean = re.sub(r"^[\s:–—-]+", "", rest).strip()
        alpha_chars = re.findall(r"[A-Za-z0-9À-ÖØ-öø-ÿ]", rest_clean)

        scopes = ALLOW_RULE_SCOPES.get(rule_tok)
        if not scopes:
            if checked_lines is None or lineno in checked_lines:
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="GUARD-ALLOW-INVALID",
                        message=f"Règle `{rule_tok}` inconnue dans `ovpt-front-guard-allow`.",
                        fix_hint="Utilisez un identifiant valide : `testid`, `testid-rename`, `raw-html`, `ovpt-colors`, `ovpt-tokens`, `i18n`, `i18n-text`, `i18n-quality`.",
                    )
                )
            continue

        if len(alpha_chars) < 4:
            if checked_lines is None or lineno in checked_lines:
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="GUARD-ALLOW-INVALID",
                        message=f"Annotation `ovpt-front-guard-allow: {rule_tok}` refusée : justification vide ou insuffisante.",
                        fix_hint="Ajoutez une justification explicite non vide dans le commentaire (ex. `/* ovpt-front-guard-allow: raw-html canvas graphique */`).",
                    )
                )
            continue

        allowed[lineno].update(scopes)
        allowed[lineno + 1].update(scopes)

    return allowed, violations


def is_line_allowed(allowed: dict[int, set[str]], line_range: range | int, *scopes: str) -> bool:
    if isinstance(line_range, int):
        alw = allowed.get(line_range, set())
        return any(s in alw for s in scopes)
    for ln in line_range:
        alw = allowed.get(ln, set())
        if any(s in alw for s in scopes):
            return True
    return False


# ---------------------------------------------------------------------------
# Regex-Aware Comment Stripping & Multiline JSX/HTML Tag Scanner
# ---------------------------------------------------------------------------

_REGEX_PREV_KEYWORDS = frozenset({
    "return", "case", "throw", "in", "of", "typeof", "void", "delete",
    "new", "yield", "await", "else", "do",
})
# Note: `<` and `>` are intentionally excluded so `</tag>` and `</span> / <a>` NEVER trigger JS regex mode!
_REGEX_PREV_PUNCT = frozenset("=([,:;!&|?{}~+*%^-")


def strip_js_ts_comments(source: str) -> str:
    """Strip `//` and `/* */` comments from JS/TS/TSX while preserving strings, regexes & exact line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    can_start_regex = True
    template_stack: list[int] = []
    in_template_text = False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_template_text:
            if ch == "\\" and i + 1 < n:
                out.append(ch)
                out.append(nxt)
                i += 2
                continue
            if ch == "$" and nxt == "{":
                out.append("${")
                template_stack.append(1)
                in_template_text = False
                can_start_regex = True
                i += 2
                continue
            if ch == "`":
                out.append("`")
                in_template_text = False
                can_start_regex = False
                i += 1
                continue
            out.append(ch)
            i += 1
            continue

        # Explicit JSX closing tag `</tag>` / `</>`: never mistake `/` for a regex literal!
        if ch == "<" and nxt == "/":
            end_gt = source.find(">", i + 2)
            nl_pos = source.find("\n", i + 2)
            if end_gt != -1 and (nl_pos == -1 or end_gt < nl_pos):
                out.append(source[i : end_gt + 1])
                i = end_gt + 1
                can_start_regex = False
                continue

        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            continue
        if ch in ("'", '"'):
            if ch == "'" and i > 0 and source[i - 1].isalpha():
                out.append(ch)
                i += 1
                continue
            q = ch
            out.append(q)
            i += 1
            while i < n:
                c = source[i]
                if c == "\n":
                    out.append("\n")
                    i += 1
                    break
                if c == "\\" and i + 1 < n:
                    out.append(c)
                    out.append(source[i + 1])
                    i += 2
                    continue
                out.append(c)
                i += 1
                if c == q:
                    break
            can_start_regex = False
            continue
        if ch == "`":
            out.append("`")
            in_template_text = True
            i += 1
            continue
        if ch == "/" and can_start_regex:
            out.append("/")
            i += 1
            in_cc = False
            while i < n:
                c = source[i]
                if c == "\n":
                    out.append("\n")
                    i += 1
                    break
                if c == "\\" and i + 1 < n and source[i + 1] != "\n":
                    out.append(c)
                    out.append(source[i + 1])
                    i += 2
                    continue
                if c == "[" and not in_cc:
                    in_cc = True
                elif c == "]" and in_cc:
                    in_cc = False
                elif c == "/" and not in_cc:
                    out.append("/")
                    i += 1
                    break
                out.append(c)
                i += 1
            can_start_regex = False
            continue
        if ch == "{" and template_stack:
            template_stack[-1] += 1
            out.append(ch)
            can_start_regex = True
            i += 1
            continue
        if ch == "}" and template_stack:
            template_stack[-1] -= 1
            out.append(ch)
            i += 1
            if template_stack[-1] == 0:
                template_stack.pop()
                in_template_text = True
            else:
                can_start_regex = False
            continue

        if ch.isalpha() or ch in "_$":
            start = i
            while i < n and (source[i].isalnum() or source[i] in "_$"):
                i += 1
            word = source[start:i]
            out.append(word)
            can_start_regex = word in _REGEX_PREV_KEYWORDS
            continue
        if ch.isdigit():
            out.append(ch)
            can_start_regex = False
            i += 1
            continue
        if ch == ">" and i > 0 and source[i - 1] == "=":
            can_start_regex = True
        elif ch in _REGEX_PREV_PUNCT:
            can_start_regex = True
        elif not ch.isspace():
            can_start_regex = False
        out.append(ch)
        i += 1
    return "".join(out)


def strip_css_comments(source: str) -> str:
    """Strip `/* ... */` comments from CSS/SCSS while preserving line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            continue
        out.append(source[i])
        i += 1
    return "".join(out)


def strip_html_comments(source: str) -> str:
    """Strip `<!-- ... -->` and `<#-- ... -->` (FreeMarker) comments while preserving newlines."""
    def _blank(m: re.Match[str]) -> str:
        return "".join("\n" if c == "\n" else " " for c in m.group(0))

    cleaned = re.sub(r"<!--.*?-->", _blank, source, flags=re.S)
    cleaned = re.sub(r"<#--.*?-->", _blank, cleaned, flags=re.S)
    return cleaned


_JSX_PRE_KEYWORDS = frozenset({
    "return", "yield", "await", "typeof", "case", "else", "in", "of", "default",
})


def _can_precede_jsx_tag(src: str, pos: int, tag_name: str) -> bool:
    """Distinguish JSX `<Tag>` from TypeScript generics `Foo<Bar>` while supporting `{/*...*/} <button>` and `<p>Voir <a ...>`."""
    j = pos - 1
    had_ws = False
    while j >= 0 and src[j] in " \t\r\n":
        had_ws = True
        j -= 1
    if j < 0:
        return True
    ch = src[j]
    # Notice `}` is included so JSX comments (`{/* ... */}` -> `{     }`) and `{expr}` never blind the next tag!
    if ch in "({[,:?=&|>!;+}":
        return True
    if ch.isalnum() or ch in "_$":
        k = j
        while k >= 0 and (src[k].isalnum() or src[k] in "_$"):
            k -= 1
        word = src[k + 1 : j + 1]
        if word in _JSX_PRE_KEYWORDS:
            return True
        # Inline JSX prose before a lowercase HTML tag (`<p>Voir <a href="...">`) has whitespace before `<`
        if had_ws and tag_name == tag_name.lower():
            return True
        return False
    # Punctuation in JSX prose (`.` / `»` / `"` / `)` before inline tag) when whitespace preceded `<`
    if had_ws and tag_name == tag_name.lower():
        return True
    return False


def parse_tag_attrs(attrs_raw: str) -> dict[str, tuple[str, str]]:
    """Parse top-level JSX/HTML tag attributes without leaking tokens inside quotes or `{...}`."""
    attrs: dict[str, tuple[str, str]] = {}
    i = 0
    n = len(attrs_raw)
    while i < n:
        while i < n and attrs_raw[i] in " \t\r\n":
            i += 1
        if i >= n:
            break
        if attrs_raw[i] == "{":
            depth = 0
            while i < n:
                c = attrs_raw[i]
                if c in ("'", '"', "`"):
                    q = c
                    i += 1
                    while i < n:
                        if attrs_raw[i] == "\\" and i + 1 < n:
                            i += 2
                            continue
                        i += 1
                        if attrs_raw[i - 1] == q:
                            break
                    continue
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                i += 1
            continue
        if not (attrs_raw[i].isalpha() or attrs_raw[i] in "_:"):
            i += 1
            continue
        name_start = i
        while i < n and (attrs_raw[i].isalnum() or attrs_raw[i] in "_.:-"):
            i += 1
        name = attrs_raw[name_start:i]
        j = i
        while j < n and attrs_raw[j] in " \t\r\n":
            j += 1
        if j >= n or attrs_raw[j] != "=":
            attrs[name] = ("bool", "true")
            i = j
            continue
        j += 1
        while j < n and attrs_raw[j] in " \t\r\n":
            j += 1
        if j >= n:
            attrs[name] = ("bool", "true")
            break
        ch = attrs_raw[j]
        if ch in ("'", '"'):
            q = ch
            j += 1
            v_start = j
            while j < n:
                if attrs_raw[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if attrs_raw[j] == q:
                    break
                j += 1
            attrs[name] = ("static", attrs_raw[v_start:j])
            i = min(j + 1, n)
        elif ch == "{":
            depth = 0
            v_start = j + 1
            while j < n:
                c = attrs_raw[j]
                if c in ("'", '"', "`"):
                    q = c
                    j += 1
                    while j < n:
                        if attrs_raw[j] == "\\" and j + 1 < n:
                            j += 2
                            continue
                        j += 1
                        if attrs_raw[j - 1] == q:
                            break
                    continue
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        inner = attrs_raw[v_start:j].strip()
                        attrs[name] = _classify_jsx_expr_value(inner)
                        j += 1
                        break
                j += 1
            i = j
        else:
            v_start = j
            while j < n and attrs_raw[j] not in " \t\r\n>":
                j += 1
            attrs[name] = ("static", attrs_raw[v_start:j])
            i = j
    return attrs


def _classify_jsx_expr_value(inner: str) -> tuple[str, str]:
    """Classify a `{...}` attribute expression as `'static'`, `'template'`, or `'expr'` accurately."""
    if len(inner) >= 2 and inner[0] in ("'", '"') and inner[-1] == inner[0]:
        q = inner[0]
        # Verify the opening quote doesn't close early (reject `"foo" + "bar"` as static!)
        k = 1
        while k < len(inner) - 1:
            if inner[k] == "\\" and k + 1 < len(inner) - 1:
                k += 2
                continue
            if inner[k] == q:
                return "expr", inner
            k += 1
        return "static", inner[1:-1]
    if len(inner) >= 2 and inner[0] == "`" and inner[-1] == "`":
        # Verify single backtick literal
        k = 1
        depth = 0
        while k < len(inner) - 1:
            if inner[k] == "\\" and k + 1 < len(inner) - 1:
                k += 2
                continue
            if inner[k] == "$" and inner[k + 1] == "{":
                depth += 1
                k += 2
                continue
            if inner[k] == "}" and depth > 0:
                depth -= 1
            elif inner[k] == "`" and depth == 0:
                return "expr", inner
            k += 1
        if "${" not in inner:
            return "static", inner[1:-1]
        return "template", inner[1:-1]
    return "expr", inner


def get_tag_attr(tag: OpeningTag, attr_name: str) -> tuple[str | None, str | None]:
    if attr_name in tag.attrs:
        return tag.attrs[attr_name]
    low = attr_name.lower()
    for k, v in tag.attrs.items():
        if k.lower() == low:
            return v
    return None, None


def parse_opening_tags(
    source: str,
    *,
    is_html: bool = False,
    line_offset: int = 0,
    base_offset: int = 0,
    _already_stripped: bool = False,
) -> list[OpeningTag]:
    """Balanced scanner extracting JSX/HTML opening tags (including JSX nested in props) with exact line numbers & file offsets."""
    if _already_stripped:
        src = source
    else:
        src = strip_html_comments(source) if is_html else strip_js_ts_comments(source)
    tags: list[OpeningTag] = []
    n = len(src)
    line = 1 + line_offset
    i = 0
    can_start_regex = True

    def skip_block(tag_close: str, idx: int, cur_line: int) -> tuple[int, int]:
        low = src[idx:].lower()
        pos = low.find(tag_close)
        if pos == -1:
            return n, cur_line + src[idx:].count("\n")
        end_idx = idx + pos + len(tag_close)
        return end_idx, cur_line + src[idx:end_idx].count("\n")

    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            i += 1
            continue

        if not is_html:
            # Explicit JSX closing tag `</tag>` / `</>`: never let `/` enter JS regex mode!
            if ch == "<" and i + 1 < n and src[i + 1] == "/":
                end_gt = src.find(">", i + 2)
                nl_pos = src.find("\n", i + 2)
                if end_gt != -1 and (nl_pos == -1 or end_gt < nl_pos):
                    i = end_gt + 1
                    can_start_regex = False
                    continue

            # Skip JS regex literals `/.../` so `/"/g` never opens a fake string
            if ch == "/" and can_start_regex and i + 1 < n and src[i + 1] not in "/*":
                i += 1
                in_cc = False
                while i < n:
                    c = src[i]
                    if c == "\n":
                        line += 1
                        i += 1
                        break
                    if c == "\\" and i + 1 < n and src[i + 1] != "\n":
                        i += 2
                        continue
                    if c == "[" and not in_cc:
                        in_cc = True
                    elif c == "]" and in_cc:
                        in_cc = False
                    elif c == "/" and not in_cc:
                        i += 1
                        break
                    i += 1
                can_start_regex = False
                continue

            if ch in ("'", '"'):
                if ch == "'" and i > 0 and src[i - 1].isalpha():
                    i += 1
                    continue
                q = ch
                i += 1
                while i < n:
                    c = src[i]
                    if c == "\n":
                        line += 1
                        i += 1
                        break
                    if c == "\\" and i + 1 < n:
                        if src[i + 1] == "\n":
                            line += 1
                        i += 2
                        continue
                    i += 1
                    if c == q:
                        break
                can_start_regex = False
                continue

            if ch == "`":
                i += 1
                while i < n:
                    c = src[i]
                    if c == "\n":
                        line += 1
                    if c == "\\" and i + 1 < n:
                        if src[i + 1] == "\n":
                            line += 1
                        i += 2
                        continue
                    i += 1
                    if c == "`":
                        break
                can_start_regex = False
                continue

        if ch != "<":
            if not is_html:
                if ch.isalpha() or ch in "_$":
                    st = i
                    while i < n and (src[i].isalnum() or src[i] in "_$"):
                        i += 1
                    can_start_regex = src[st:i] in _REGEX_PREV_KEYWORDS
                    continue
                if ch == ">" and i > 0 and src[i - 1] == "=":
                    can_start_regex = True
                elif ch in _REGEX_PREV_PUNCT:
                    can_start_regex = True
                elif not ch.isspace():
                    can_start_regex = False
            i += 1
            continue

        if i + 1 >= n or not src[i + 1].isalpha():
            can_start_regex = False
            i += 1
            continue

        name_start = i + 1
        j = name_start
        while j < n and (src[j].isalnum() or src[j] in "._:-"):
            j += 1
        tag_name = src[name_start:j]

        if not is_html and not _can_precede_jsx_tag(src, i, tag_name):
            i += 1
            continue
        if j >= n or src[j] not in " \t\r\n>/":
            i += 1
            continue
        if not is_html and len(tag_name) == 1 and tag_name.isupper():
            i += 1
            continue
        if not is_html and re.match(r"^\s+extends\b", src[j : j + 20]):
            i += 1
            continue

        start_line = line
        attr_start = j
        cur_line = line
        brace_depth = 0
        found_end = False
        is_self_closing = False

        while j < n:
            c = src[j]
            if c == "\n":
                cur_line += 1
                j += 1
                continue
            if c in ("'", '"', "`"):
                q = c
                j += 1
                while j < n:
                    sc = src[j]
                    if sc == "\n":
                        cur_line += 1
                        if q != "`":
                            j += 1
                            break
                    if sc == "\\" and j + 1 < n:
                        if src[j + 1] == "\n":
                            cur_line += 1
                        j += 2
                        continue
                    j += 1
                    if sc == q:
                        break
                continue
            if not is_html:
                if c == "{":
                    brace_depth += 1
                    j += 1
                    continue
                if c == "}":
                    if brace_depth > 0:
                        brace_depth -= 1
                    j += 1
                    continue
            if brace_depth == 0:
                if c == "/" and j + 1 < n and src[j + 1] == ">":
                    is_self_closing = True
                    attrs_raw = src[attr_start:j]
                    end_offset_local = j + 2
                    found_end = True
                    break
                if c == ">":
                    attrs_raw = src[attr_start:j]
                    end_offset_local = j + 1
                    found_end = True
                    break
                if c == "<" and is_html:
                    break
            j += 1

        if not found_end:
            i += 1
            continue

        parsed_attrs = parse_tag_attrs(attrs_raw)
        tags.append(
            OpeningTag(
                name=tag_name,
                start_line=start_line,
                end_line=cur_line,
                attrs_raw=attrs_raw,
                is_self_closing=is_self_closing,
                end_offset=base_offset + end_offset_local,
                attrs=parsed_attrs,
            )
        )

        # Recursively discover JSX tags passed inside JSX props with EXACT root file `base_offset`!
        if not is_html and "<" in attrs_raw:
            for _ak, (akind, aval) in parsed_attrs.items():
                if akind == "expr" and "<" in aval:
                    pos_in_attrs = attrs_raw.find(aval)
                    if pos_in_attrs >= 0:
                        prop_line_off = start_line - 1 + attrs_raw[:pos_in_attrs].count("\n")
                        child_base = base_offset + attr_start + pos_in_attrs
                        tags.extend(
                            parse_opening_tags(
                                aval,
                                is_html=False,
                                line_offset=prop_line_off,
                                base_offset=child_base,
                                _already_stripped=True,
                            )
                        )

        i = end_offset_local
        line = cur_line
        can_start_regex = False

        if is_html and not is_self_closing and tag_name.lower() in ("script", "style"):
            i, line = skip_block(f"</{tag_name.lower()}>", i, line)

    return tags


# ---------------------------------------------------------------------------
# Guard 1 — GUARD-TESTID
# ---------------------------------------------------------------------------


def _validate_testid_value(
    rel_path: str,
    lineno: int,
    kind: str,
    val: str,
    attr_name: str,
    allowed: dict[int, set[str]],
    tag_lines: range,
) -> list[Violation]:
    issues: list[Violation] = []
    if is_line_allowed(allowed, tag_lines, "GUARD-TESTID", "testid-format"):
        return issues

    if kind == "bool":
        issues.append(
            Violation(
                file=rel_path,
                line=lineno,
                rule="GUARD-TESTID",
                message=f"Attribut `{attr_name}` sans valeur (booléen nu interdit).",
                fix_hint=f"Fournissez une valeur `kebab-case` explicite (ex. `{attr_name}=\"settings-save-btn\"`).",
            )
        )
        return issues

    if PII_SECRET_IN_TESTID_RE.search(val) or (kind == "expr" and PII_EXPR_IDENT_RE.search(val)):
        issues.append(
            Violation(
                file=rel_path,
                line=lineno,
                rule="GUARD-TESTID",
                message=f"PII, secret ou UUID brut détecté dans `{attr_name}` (`{val[:60]}`).",
                fix_hint="Supprimez toute donnée personnelle, secret ou UUID brut du `data-testid` (utilisez un slug métier stable en `kebab-case`).",
            )
        )
        return issues

    if kind == "static":
        if not KEBAB_TESTID_RE.match(val):
            issues.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="GUARD-TESTID",
                    message=f"`{attr_name}=\"{val}\"` ne respecte pas le format strict `kebab-case` (`<scope>-<role>-<action>`).",
                    fix_hint="Renommez en minuscules avec tirets et au moins 2 segments (ex. `settings-save-btn`).",
                )
            )
    elif kind == "template":
        segments = re.split(r"\$\{[^}]*\}", val)
        non_empty = [s for s in segments if s]
        bad_static = any(not re.match(r"^[a-z0-9-]+$", s) for s in non_empty)
        bad_prefix = bool(segments[0]) and not re.match(r"^[a-z]", segments[0])
        has_hyphen = any("-" in s for s in non_empty)
        if not val.strip() or not non_empty or bad_static or bad_prefix or not has_hyphen:
            issues.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="GUARD-TESTID",
                    message=f"`{attr_name}` dynamique `` `{val}` `` contient des segments statiques non conformes au `kebab-case`.",
                    fix_hint="Utilisez des segments statiques en `kebab-case` minuscules avec tiret (ex. `` `user-row-${id}` `` ou `` `${testId}-close` ``).",
                )
            )
    return issues


def check_guard_testid(
    rel_path: str,
    content: str,
    file_diff: FileDiff | None,
    tags: list[OpeningTag],
    allowed: dict[int, set[str]],
    *,
    strict: bool,
) -> list[Violation]:
    ext = Path(rel_path).suffix.lower()
    if ext not in FRONT_MARKUP_EXTS:
        return []

    violations: list[Violation] = []
    added_lines = set(file_diff.added_lines.keys()) if file_diff is not None else None
    is_ds_file = is_ds_primitive_file(rel_path)
    is_html = ext in (".html", ".ftl")

    for tag in tags:
        tag_range = range(tag.start_line, tag.end_line + 1)
        if not strict and added_lines is not None and not any(ln in added_lines for ln in tag_range):
            continue

        tag_lower = tag.name.lower()
        is_native = is_html or (tag.name == tag_lower)

        present_testid_attr: str | None = None
        for attr in TESTID_ATTR_NAMES:
            kind, val = get_tag_attr(tag, attr)
            if kind is not None and val is not None:
                present_testid_attr = attr
                violations.extend(
                    _validate_testid_value(rel_path, tag.start_line, kind, val, attr, allowed, tag_range)
                )

        if is_line_allowed(allowed, tag_range, "GUARD-TESTID", "testid-missing"):
            continue

        needs_testid = False
        reason_label = f"<{tag.name}>"

        if is_native:
            if tag_lower in NATIVE_INTERACTIVE_TAGS:
                if tag_lower == "input":
                    _, inp_type = get_tag_attr(tag, "type")
                    if (inp_type or "").lower() == "hidden":
                        continue
                needs_testid = True
            else:
                _, role_val = get_tag_attr(tag, "role")
                if role_val and role_val.lower() in INTERACTIVE_ARIA_ROLES:
                    needs_testid = True
                    reason_label = f'<{tag.name} role="{role_val}">'
        else:
            base_comp = tag.name.rsplit(".", 1)[-1]
            if base_comp in DS_COMPONENTS_REQUIRING_TESTID:
                needs_testid = True
                for acc in DS_COMPONENTS_REQUIRING_TESTID[base_comp]:
                    k, _ = get_tag_attr(tag, acc)
                    if k is not None:
                        present_testid_attr = acc
                        break
            else:
                _, role_val = get_tag_attr(tag, "role")
                if role_val and role_val.lower() in INTERACTIVE_ARIA_ROLES:
                    needs_testid = True
                    reason_label = f'<{tag.name} role="{role_val}">'

        if not needs_testid or present_testid_attr is not None:
            continue

        if is_ds_file and re.search(r"\{\s*\.\.\.[A-Za-z_$][A-Za-z0-9_$.]*\s*\}", tag.attrs_raw):
            continue

        violations.append(
            Violation(
                file=rel_path,
                line=tag.start_line,
                rule="GUARD-TESTID",
                message=f"Élément interactif ou repère {reason_label} sans attribut `data-testid`.",
                fix_hint="Ajoutez un `data-testid=\"<scope>-<role>-<action>\"` stable en `kebab-case` (règle GEMINI.md §9).",
            )
        )

    # Anti-silent-removal / anti-silent-rename (requires explicit `testid-rename` or `guard-testid`)
    if file_diff is not None and file_diff.removed_lines:
        removed_tids: dict[str, int] = {}
        for old_ln, txt in file_diff.removed_lines:
            for m in STATIC_TESTID_EXTRACT_RE.finditer(txt):
                removed_tids.setdefault(m.group(2), old_ln)
        if removed_tids:
            added_tids = {
                m.group(2)
                for txt in file_diff.added_lines.values()
                for m in STATIC_TESTID_EXTRACT_RE.finditer(txt)
            }
            remaining_tids = {m.group(2) for m in STATIC_TESTID_EXTRACT_RE.finditer(content)}
            has_rename_allow = any(
                "testid-rename" in allowed.get(ln, set())
                for ln in file_diff.added_lines
            )
            if not has_rename_allow:
                for tid, old_ln in sorted(removed_tids.items()):
                    if tid not in added_tids and tid not in remaining_tids:
                        violations.append(
                            Violation(
                                file=rel_path,
                                line=old_ln,
                                rule="GUARD-TESTID",
                                message=f"Suppression ou renommage silencieux du `data-testid=\"{tid}\"` existant (risque de casse E2E).",
                                fix_hint="Conservez le `data-testid` existant ou documentez le renommage avec `ovpt-front-guard-allow: testid-rename <justification>`.",
                            )
                        )

    return violations


# ---------------------------------------------------------------------------
# Guard 2 — GUARD-RAW-HTML
# ---------------------------------------------------------------------------


def _is_static_inline_jsx_style(style_expr: str) -> tuple[bool, str]:
    """Return `(is_violation, sample_prop)` if a JSX `style={{ ... }}` has hardcoded static CSS."""
    body = style_expr.strip()
    # Strip trailing TypeScript type assertions (`{ padding: "12px" } as React.CSSProperties`)
    body = re.sub(r"\s+as\s+[A-Za-z0-9_.<>,\s|&\[\]]+$", "", body).strip()
    if body.startswith("{") and body.endswith("}"):
        body = body[1:-1].strip()
    if not body or ":" not in body:
        return False, ""

    entries: list[str] = []
    cur: list[str] = []
    depth = 0
    in_q: str | None = None
    i = 0
    while i < len(body):
        c = body[i]
        if in_q:
            cur.append(c)
            if c == "\\" and i + 1 < len(body):
                cur.append(body[i + 1])
                i += 2
                continue
            if c == in_q:
                in_q = None
            i += 1
            continue
        if c in ("'", '"', "`"):
            in_q = c
            cur.append(c)
        elif c in "([{":
            depth += 1
            cur.append(c)
        elif c in ")]}":
            depth = max(0, depth - 1)
            cur.append(c)
        elif c == "," and depth == 0:
            entries.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    if cur:
        entries.append("".join(cur).strip())

    for entry in entries:
        if not entry or entry.startswith("...") or ":" not in entry:
            continue
        k_raw, v_raw = entry.split(":", 1)
        key = k_raw.strip()
        # Allow CSS custom properties (`"--ovpt-x"`, `'--ovpt-x'`, `["--ovpt-x" as string]`)
        if key.startswith("[") and key.endswith("]"):
            inner_k = re.sub(r"\s+as\s+.*$", "", key[1:-1]).strip().strip("'\"")
            if inner_k.startswith("--"):
                continue
        key_clean = key.strip("'\"")
        if key_clean.startswith("--"):
            continue
        val = v_raw.strip()
        if "${" in val:
            continue
        # Static string literal (including static backticks without `${...}`) or bare numeric literal
        if re.match(r"^(?:['\"`][^'\"`]*['\"`]|-?\d+(?:\.\d+)?)$", val):
            if "var(--" in val:
                continue
            return True, f"{key_clean}: {val}"
    return False, ""


def _is_static_inline_html_style(style_val: str) -> tuple[bool, str]:
    for decl in style_val.split(";"):
        decl = decl.strip()
        if not decl or ":" not in decl:
            continue
        prop, val = decl.split(":", 1)
        prop = prop.strip()
        val = val.strip()
        if prop.startswith("--") or "var(--" in val or "${" in val:
            continue
        return True, f"{prop}: {val}"
    return False, ""


def _extract_html_script_lines(content: str) -> set[int]:
    """Return 1-based line numbers inside `<script>...</script>` blocks in HTML/FTL."""
    lines_in_script: set[int] = set()
    in_script = False
    for lineno, ln in enumerate(content.splitlines(), start=1):
        low = ln.lower()
        if "<script" in low:
            in_script = True
        if in_script:
            lines_in_script.add(lineno)
        if "</script>" in low:
            in_script = False
    return lines_in_script


def check_guard_raw_html(
    rel_path: str,
    content: str,
    file_diff: FileDiff | None,
    tags: list[OpeningTag],
    allowed: dict[int, set[str]],
    *,
    strict: bool,
) -> list[Violation]:
    ext = Path(rel_path).suffix.lower()
    if ext not in (FRONT_CODE_EXTS | frozenset({".html", ".ftl"})):
        return []

    violations: list[Violation] = []
    added_lines = set(file_diff.added_lines.keys()) if file_diff is not None else None
    is_ds_file = is_ds_primitive_file(rel_path)
    is_html = ext in (".html", ".ftl")

    # 1. Native browser popups (in HTML/FTL only inside `<script>` or `on*=` handlers, avoiding prose!)
    script_lines = _extract_html_script_lines(content) if is_html else None
    cleaned_js = strip_js_ts_comments(strip_html_comments(content)) if is_html else strip_js_ts_comments(content)
    for lineno, line_txt in enumerate(cleaned_js.splitlines(), start=1):
        if not strict and added_lines is not None and lineno not in added_lines:
            continue
        if is_html and script_lines is not None and lineno not in script_lines:
            if not re.search(r"\bon[a-z]+\s*=", line_txt, re.I):
                continue
        if is_line_allowed(allowed, lineno, "GUARD-RAW-HTML"):
            continue
        if POPUP_DECL_RE.search(line_txt):
            continue
        no_strings = re.sub(r"""'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|`(?:[^`\\]|\\.)*`""", '""', line_txt)
        m = NATIVE_POPUP_RE.search(no_strings)
        if m:
            # Skip TypeScript method signatures (`confirm(msg: string): Promise<boolean>`)
            after_paren = no_strings[m.end() :]
            if re.match(r"^\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\??\s*:", after_paren):
                continue
            fn = m.group(1)
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="GUARD-RAW-HTML",
                    message=f"Popup navigateur native `{fn}()` interdite (rendu moche/bloquant hors Design System).",
                    fix_hint="Utilisez la modale/notification Design System OVPT (`ConfirmDialog`, `ModalDialog`, `Toast`).",
                )
            )

    if ext not in FRONT_MARKUP_EXTS:
        return violations

    # 2. Tag-level checks on `.tsx`, `.jsx`, `.html`, `.ftl`
    for tag in tags:
        tag_range = range(tag.start_line, tag.end_line + 1)
        if not strict and added_lines is not None and not any(ln in added_lines for ln in tag_range):
            continue
        if is_line_allowed(allowed, tag_range, "GUARD-RAW-HTML"):
            continue

        tag_lower = tag.name.lower()
        is_native = is_html or (tag.name == tag_lower)

        if is_native and tag_lower in ARCHAIC_TAGS:
            violations.append(
                Violation(
                    file=rel_path,
                    line=tag.start_line,
                    rule="GUARD-RAW-HTML",
                    message=f"Balise HTML archaïque `<{tag_lower}>` interdite.",
                    fix_hint="Remplacez par une balise sémantique moderne stylée via les tokens CSS OVPT.",
                )
            )

        if is_native:
            for attr in LEGACY_HTML_ATTRS:
                k, _ = get_tag_attr(tag, attr)
                if k is not None:
                    violations.append(
                        Violation(
                            file=rel_path,
                            line=tag.start_line,
                            rule="GUARD-RAW-HTML",
                            message=f"Attribut HTML historique `{attr}=` interdit sur `<{tag_lower}>`.",
                            fix_hint="Utilisez des classes CSS / tokens OVPT au lieu d'attributs de présentation HTML legacy.",
                        )
                    )

        s_kind, s_val = get_tag_attr(tag, "style")
        is_hidden_file_input = (
            is_native
            and tag_lower == "input"
            and (get_tag_attr(tag, "type")[1] or "").lower() == "file"
            and bool(HIDDEN_FILE_INPUT_RE.search(tag.attrs_raw))
        )
        if s_kind is not None and s_val is not None and not is_hidden_file_input:
            if s_kind == "expr" and s_val.lstrip().startswith("{"):
                bad_style, sample = _is_static_inline_jsx_style(s_val)
                if bad_style:
                    violations.append(
                        Violation(
                            file=rel_path,
                            line=tag.start_line,
                            rule="GUARD-RAW-HTML",
                            message=f"Style inline statique sauvage `style={{{{ {sample} }}}}` sur `<{tag.name}>`.",
                            fix_hint="Déplacez le style statique dans une feuille CSS avec tokens OVPT (seules les valeurs dynamiques calculées et variables `--*` sont autorisées en inline).",
                        )
                    )
            elif s_kind == "static":
                bad_style, sample = _is_static_inline_html_style(s_val)
                if bad_style:
                    violations.append(
                        Violation(
                            file=rel_path,
                            line=tag.start_line,
                            rule="GUARD-RAW-HTML",
                            message=f"Attribut `style=\"{sample}\"` statique sauvage sur `<{tag.name}>`.",
                            fix_hint="Déplacez le style dans une classe CSS utilisant les tokens OVPT (ou justifiez avec `ovpt-front-guard-allow: raw-html <motif>`).",
                        )
                    )

        if is_ds_file or not is_native:
            continue

        if tag_lower in RAW_BRICK_TAGS:
            violations.append(
                Violation(
                    file=rel_path,
                    line=tag.start_line,
                    rule="GUARD-RAW-HTML",
                    message=f"Brique HTML brute `<{tag_lower}>` interdite hors primitive Design System OVPT.",
                    fix_hint="Utilisez la primitive Design System OVPT dédiée (`Combobox`/`Select`, `ModalDialog`, `TechnicalDetails`, séparateur CSS OVPT, etc.).",
                )
            )
        elif tag_lower == "input":
            _, inp_type = get_tag_attr(tag, "type")
            t_low = (inp_type or "").lower()
            if t_low in RAW_INPUT_TYPES:
                if t_low == "file" and is_hidden_file_input:
                    continue
                violations.append(
                    Violation(
                        file=rel_path,
                        line=tag.start_line,
                        rule="GUARD-RAW-HTML",
                        message=f"Champ HTML brut `<input type=\"{t_low}\">` interdit hors primitive Design System OVPT.",
                        fix_hint=(
                            "Masquez `<input type=\"file\" className=\"sr-only\" />` derrière un bouton stylé DS OVPT."
                            if t_low == "file"
                            else "Utilisez le composant Design System OVPT (`ToggleSwitch`, `Checkbox`, `Combobox`, etc.)."
                        ),
                    )
                )
        elif tag_lower == "table":
            c1, v1 = get_tag_attr(tag, "className")
            c2, v2 = get_tag_attr(tag, "class")
            has_cls = (c1 is not None and bool((v1 or "").strip())) or (c2 is not None and bool((v2 or "").strip()))
            if not has_cls:
                violations.append(
                    Violation(
                        file=rel_path,
                        line=tag.start_line,
                        rule="GUARD-RAW-HTML",
                        message="Tableau HTML brut `<table>` sans habillage/classe Design System OVPT.",
                        fix_hint="Appliquez une classe de tableau stylée du Design System OVPT (ex. `className=\"ovpt-table\"`).",
                    )
                )

    return violations


# ---------------------------------------------------------------------------
# Guard 3 — GUARD-OVPT-COLORS (Direction 1 Strict)
# ---------------------------------------------------------------------------


def _selector_is_dark(selector_line: str) -> bool:
    """Detect genuine Dark-mode selectors while NEVER triggering on `:not([data-theme="dark"])`."""
    low = selector_line.lower()
    # Remove all `:not(...)` clauses first (canonical OVPT Light mode uses `:not([data-theme="dark"])`!)
    without_not = re.sub(r":not\([^)]*\)", "", low)
    if any(tok in without_not for tok in ('data-theme="light"', "data-theme='light'", 'content="light"')):
        return False
    return bool(
        "prefers-color-scheme: dark" in without_not
        or 'data-theme="dark"' in without_not
        or "data-theme='dark'" in without_not
        or re.search(r"(?:^|[\s,{])\.dark(?:\b|[\s,{:])", without_not)
    )


def _selector_is_light(selector_line: str) -> bool:
    low = selector_line.lower()
    without_not = re.sub(r":not\([^)]*\)", "", low)
    return bool(
        'data-theme="light"' in without_not
        or "data-theme='light'" in without_not
        or 'content="light"' in without_not
        or "prefers-color-scheme: light" in without_not
    )


def _check_direction1_token_freeze(
    rel_path: str,
    content: str,
    added_lines: set[int] | None,
    allowed: dict[int, set[str]],
    *,
    strict: bool,
) -> list[Violation]:
    """Protect frozen Direction 1 canonical tokens (blocks ANY hex/rgb/named drift) inside token files."""
    violations: list[Violation] = []
    cleaned = strip_css_comments(content) if rel_path.endswith((".css", ".scss")) else strip_html_comments(content)
    lines = cleaned.splitlines()

    dark_depth = 0
    forced_depth = 0
    brace_depth = 0
    pending_dark = False
    pending_forced = False

    for lineno, line_txt in enumerate(lines, start=1):
        low = line_txt.lower()
        if "forced-colors" in low:
            pending_forced = True
        if _selector_is_light(low):
            pending_dark = False
        elif _selector_is_dark(low):
            pending_dark = True

        # Explicit `color-scheme: light;` inside a rule overrides any pending/inherited dark state
        if re.search(r"\bcolor-scheme\s*:\s*light\s*;", low):
            dark_depth = 0
            pending_dark = False

        opens = line_txt.count("{")
        closes = line_txt.count("}")
        if pending_forced and opens > 0:
            if forced_depth == 0:
                forced_depth = brace_depth + 1
            pending_forced = False
        if pending_dark and opens > 0:
            if dark_depth == 0:
                dark_depth = brace_depth + 1
            pending_dark = False
        brace_depth = max(0, brace_depth + opens - closes)
        if dark_depth > 0 and brace_depth < dark_depth:
            dark_depth = 0
        if forced_depth > 0 and brace_depth < forced_depth:
            forced_depth = 0

        if forced_depth > 0:
            continue
        if not strict and added_lines is not None and lineno not in added_lines:
            continue
        if is_line_allowed(allowed, lineno, "GUARD-OVPT-COLORS", "ovpt-tokens"):
            continue

        m = CSS_VAR_DECL_RE.match(line_txt)
        if not m:
            continue
        var_name = m.group(1).lower()
        var_val = re.sub(r"\s*!important\s*$", "", m.group(2).strip().lower()).strip()
        if var_val.startswith("var(--"):
            continue

        expected_map = FROZEN_DARK_TOKENS if dark_depth > 0 else FROZEN_LIGHT_TOKENS
        mode_label = "Dark" if dark_depth > 0 else "Light"
        if var_name in expected_map and var_val not in expected_map[var_name]:
            expected_str = "/".join(v.upper() for v in sorted(expected_map[var_name]))
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="GUARD-OVPT-COLORS",
                    message=(
                        f"Dérive du gel OVPT Direction 1 ({mode_label}) : `{var_name}: {m.group(2).strip()}` "
                        f"(attendu `{expected_str}`)."
                    ),
                    fix_hint=f"Conservez le token canonique Direction 1 `{expected_str}` (ou justifiez explicitement avec `ovpt-front-guard-allow: ovpt-tokens <motif>`).",
                )
            )
    return violations


def _extract_html_style_root_var_lines(content: str) -> set[int]:
    allowed_var_lines: set[int] = set()
    in_style = False
    for lineno, ln in enumerate(content.splitlines(), start=1):
        low = ln.lower()
        if "<style" in low:
            in_style = True
        if in_style and CSS_VAR_DECL_RE.match(ln):
            allowed_var_lines.add(lineno)
        if "</style>" in low:
            in_style = False
    return allowed_var_lines


def _strip_var_names_keep_fallbacks(val: str) -> str:
    """Replace `var(--token)` with empty string, but keep `fallback` inside `var(--token, fallback)`."""
    return re.sub(r"var\(\s*--[A-Za-z0-9_-]+\s*(?:,\s*([^)]*))?\)", lambda m: m.group(1) or "", val)


def check_guard_ovpt_colors(
    rel_path: str,
    content: str,
    file_diff: FileDiff | None,
    allowed: dict[int, set[str]],
    *,
    strict: bool,
) -> list[Violation]:
    ext = Path(rel_path).suffix.lower()
    if ext not in FRONT_ALL_EXTS:
        return []

    added_lines = set(file_diff.added_lines.keys()) if file_diff is not None else None

    if is_token_file(rel_path):
        return _check_direction1_token_freeze(rel_path, content, added_lines, allowed, strict=strict)

    violations: list[Violation] = []
    standalone_var_lines: set[int] = set()
    if is_standalone_theme_html(rel_path):
        standalone_var_lines = _extract_html_style_root_var_lines(content)
        violations.extend(
            _check_direction1_token_freeze(rel_path, content, added_lines, allowed, strict=strict)
        )

    if ext in FRONT_STYLE_EXTS:
        cleaned = strip_css_comments(content)
    elif ext in (".html", ".ftl"):
        cleaned = strip_html_comments(content)
    else:
        cleaned = strip_js_ts_comments(content)

    for lineno, line_txt in enumerate(cleaned.splitlines(), start=1):
        if not strict and added_lines is not None and lineno not in added_lines:
            continue
        if lineno in standalone_var_lines:
            continue
        if is_line_allowed(allowed, lineno, "GUARD-OVPT-COLORS"):
            continue
        if not line_txt.strip():
            continue

        flagged_this_line = False

        # 1. Tailwind arbitrary colors
        tw_m = TAILWIND_ARB_COLOR_RE.search(line_txt)
        if tw_m:
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="GUARD-OVPT-COLORS",
                    message=f"Couleur arbitraire Tailwind `{tw_m.group(0)}` interdite hors tokens OVPT Direction 1.",
                    fix_hint="Utilisez un token CSS OVPT (`var(--ovpt-...)` ou classe sémantique Direction 1).",
                )
            )
            continue

        # 2. Hex colors (strip URL fragments, `url(...)`, DOM ID lookups, HTML entities)
        sanitized = re.sub(r"""(?:href|action|to|xlink:href)\s*=\s*['"]#[^'"]*['"]""", "", line_txt, flags=re.I)
        sanitized = re.sub(r"""url\(\s*['"]?[^)]*\)""", "", sanitized, flags=re.I)
        sanitized = re.sub(r"""(?:querySelector|getElementById)\(\s*['"]#[^'"]*['"]""", "", sanitized)
        sanitized = re.sub(r"&#x?[0-9a-fA-F]+;", "", sanitized)

        if not (ext in FRONT_STYLE_EXTS and ":" not in sanitized):
            hm6 = HEX_6_8_RE.search(sanitized)
            if hm6:
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="GUARD-OVPT-COLORS",
                        message=f"Couleur hexadécimale en dur `#{hm6.group(1)}` interdite hors fichier officiel de tokens.",
                        fix_hint="Remplacez par une variable CSS OVPT Direction 1 (`var(--ovpt-...)` définie dans `tokens.css`).",
                    )
                )
                flagged_this_line = True
            else:
                hm3 = HEX_3_4_COLOR_CTX_RE.search(sanitized)
                if hm3:
                    violations.append(
                        Violation(
                            file=rel_path,
                            line=lineno,
                            rule="GUARD-OVPT-COLORS",
                            message=f"Couleur hexadécimale courte `#{hm3.group(1)}` interdite hors fichier officiel de tokens.",
                            fix_hint="Remplacez par une variable CSS OVPT Direction 1 (`var(--ovpt-...)`).",
                        )
                    )
                    flagged_this_line = True

        if flagged_this_line:
            continue

        # 3. Color functions (`rgb`, `rgba`, `hsl`, `hsla`, `oklch`, `lab`, `lch`, `hwb`)
        for fm in COLOR_FUNC_RE.finditer(sanitized):
            fn_name = fm.group(1)
            args = fm.group(2)
            if "var(--" in args and not re.search(r"#[0-9a-fA-F]{3,8}", args):
                continue
            violations.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="GUARD-OVPT-COLORS",
                    message=f"Fonction couleur brute `{fn_name}({args.strip()[:40]})` interdite hors tokens OVPT.",
                    fix_hint="Utilisez une variable CSS OVPT (`var(--ovpt-...)`) ou `color-mix(in srgb, var(--ovpt-...) ..., transparent)`.",
                )
            )
            flagged_this_line = True
            break

        if flagged_this_line:
            continue

        # 4. Named CSS colors (CSS/SCSS: full declaration; JS/TS/JSX/HTML: strictly the single bound string value)
        prop_re = CSS_COLOR_PROP_RE if ext in FRONT_STYLE_EXTS else INLINE_COLOR_PROP_RE
        for pm in prop_re.finditer(sanitized):
            prop = pm.group("prop")
            val_raw = pm.group("val")
            if ext in FRONT_STYLE_EXTS and re.search(r"\b(?:string|number|boolean|undefined|null|readonly)\b", val_raw):
                continue
            val_expanded = _strip_var_names_keep_fallbacks(val_raw)
            tokens_to_check = re.findall(r"\b[a-zA-Z]+\b", val_expanded)
            for tok in tokens_to_check:
                tl = tok.lower()
                if tl in ALLOWED_CSS_COLOR_KEYWORDS:
                    continue
                if tl in CSS_NAMED_COLORS:
                    violations.append(
                        Violation(
                            file=rel_path,
                            line=lineno,
                            rule="GUARD-OVPT-COLORS",
                            message=f"Couleur nommée CSS brute `{tok}` interdite dans `{prop}`.",
                            fix_hint="Utilisez une variable CSS OVPT Direction 1 (`var(--ovpt-...)`) ou `transparent`/`currentColor`.",
                        )
                    )
                    flagged_this_line = True
                    break
            if flagged_this_line:
                break

    return violations


# ---------------------------------------------------------------------------
# Guard 4 — GUARD-I18N (Existence + Anti-"Truc Moche" + N-Locale Parity + Zero Hardcoded)
# ---------------------------------------------------------------------------


def _flatten_json_with_lines(
    raw_text: str, data: Any
) -> tuple[dict[str, Any], set[str], dict[str, int]]:
    """Flatten flat or nested JSON into `(leaves, branches, exact_full_key_to_line)`."""
    leaves: dict[str, Any] = {}
    branches: set[str] = set()

    def walk(obj: Any, prefix: str) -> None:
        if isinstance(obj, dict):
            if prefix:
                branches.add(prefix)
            for k, v in obj.items():
                nk = f"{prefix}.{k}" if prefix else str(k)
                if isinstance(v, dict):
                    walk(v, nk)
                else:
                    leaves[nk] = v
        elif prefix:
            leaves[prefix] = obj

    walk(data, "")

    # Track object nesting stack so nested keys (`a.title` vs `b.title`) map to their exact line!
    key_lines: dict[str, int] = {}
    stack: list[str] = []
    prop_re = re.compile(r'^\s*"((?:\\.|[^"\\])*)"\s*:\s*(.*)$')
    for lineno, ln in enumerate(raw_text.splitlines(), start=1):
        stripped = ln.strip()
        pm = prop_re.match(ln)
        if pm:
            raw_k = pm.group(1)
            rhs = pm.group(2).strip()
            full_k = ".".join([*stack, raw_k]) if stack else raw_k
            key_lines.setdefault(full_k, lineno)
            if rhs.startswith("{") and not re.search(r"}\s*,?\s*$", rhs):
                stack.append(raw_k)
            continue
        if stripped.startswith("}") and stack:
            stack.pop()

    resolved_lines = {k: key_lines.get(k, 1) for k in leaves}
    return leaves, branches, resolved_lines


def _parse_properties_file(raw_text: str) -> tuple[dict[str, str], dict[str, int]]:
    leaves: dict[str, str] = {}
    key_lines: dict[str, int] = {}
    for lineno, ln in enumerate(raw_text.splitlines(), start=1):
        s = ln.strip()
        if not s or s.startswith(("#", "!")):
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            k = k.strip()
            if k:
                leaves[k] = v.strip()
                key_lines[k] = lineno
    return leaves, key_lines


def _extract_inline_html_i18n(rel_path: str, raw_text: str) -> LocaleCatalog | None:
    """Parse `var I18N = { fr: { ... }, en: { ... } }` inside standalone OVPT HTML files."""
    m = re.search(r"\b(?:var|const|let)\s+I18N\s*=\s*\{", raw_text)
    if not m:
        return None
    start = m.end() - 1
    n = len(raw_text)
    depth = 0
    end = -1
    i = start
    while i < n:
        c = raw_text[i]
        if c in ("'", '"'):
            q = c
            i += 1
            while i < n:
                if raw_text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
                if raw_text[i - 1] == q:
                    break
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                end = i + 1
                break
        i += 1
    if end == -1:
        return None

    block = raw_text[start:end]
    base_line = raw_text[:start].count("\n") + 1
    locales_map: dict[str, str] = {}
    leaves_map: dict[str, dict[str, Any]] = {}
    branches_map: dict[str, set[str]] = {}
    lines_map: dict[str, dict[str, int]] = {}

    lang_re = re.compile(r"(?:^|[,{\s])(['\"]?)(?P<code>[a-z]{2})\1\s*:\s*\{")
    for lm in lang_re.finditer(block):
        code = lm.group("code")
        b_start = lm.end() - 1
        b_depth = 0
        b_end = -1
        j = b_start
        while j < len(block):
            c = block[j]
            if c in ("'", '"'):
                q = c
                j += 1
                while j < len(block):
                    if block[j] == "\\" and j + 1 < len(block):
                        j += 2
                        continue
                    j += 1
                    if block[j - 1] == q:
                        break
                continue
            if c == "{":
                b_depth += 1
            elif c == "}":
                b_depth -= 1
                if b_depth == 0:
                    b_end = j + 1
                    break
            j += 1
        if b_end == -1:
            continue
        lang_obj_txt = block[b_start:b_end]
        json_like = re.sub(r'(?m)^(\s*)([A-Za-z_$][A-Za-z0-9_$-]*)(\s*:)', r'\1"\2"\3', lang_obj_txt)
        json_like = re.sub(r",(\s*})", r"\1", json_like)
        try:
            parsed = json.loads(json_like)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        l_off = base_line + block[:b_start].count("\n") - 1
        leaves, branches, klines = _flatten_json_with_lines(lang_obj_txt, parsed)
        locales_map[code] = rel_path
        leaves_map[code] = leaves
        branches_map[code] = branches
        lines_map[code] = {k: ln + l_off for k, ln in klines.items()}

    if len(locales_map) < 2:
        return None
    return LocaleCatalog(
        group_dir=rel_path,
        kind="inline-html",
        locales=locales_map,
        leaves=leaves_map,
        branches=branches_map,
        key_lines=lines_map,
    )


def extract_placeholders(value: str) -> tuple[set[str], list[str]]:
    """Extract syntax-typed placeholders (`{{var}}`, `{var}`, `%{var}`) and return `(typed_tokens, syntax_errors)`."""
    errors: list[str] = []
    prose_json_masked = re.sub(
        r"(?:\bJSON\b|\bobjet\b|\bobject\b|\bobjekt\b|\bex\.?\s*:?|\be\.g\.?\s*:?|\bz\.\s*b\.?\s*:?)[^;\n]{0,40}\{\}",
        "JSON_EMPTY_OBJ",
        value,
        flags=re.IGNORECASE,
    )
    if EMPTY_BRACE_PH_RE.search(prose_json_masked):
        errors.append("placeholder vide (`{}` ou `{{}}`)")
    if TRIPLE_BRACE_PH_RE.search(prose_json_masked):
        errors.append("triple accolade invalide (`{{{...}}}`)")

    typed_tokens: set[str] = set()
    masked = prose_json_masked
    for m in DOUBLE_BRACE_PH_RE.finditer(prose_json_masked):
        typed_tokens.add(f"{{{{{m.group(1)}}}}}")
    masked = DOUBLE_BRACE_PH_RE.sub("", masked)

    for m in PERCENT_BRACE_PH_RE.finditer(masked):
        typed_tokens.add(f"%{{{m.group(1)}}}")
    masked = PERCENT_BRACE_PH_RE.sub("", masked)

    for m in SINGLE_BRACE_PH_RE.finditer(masked):
        typed_tokens.add(f"{{{m.group(1)}}}")
    masked = SINGLE_BRACE_PH_RE.sub("", masked)

    if "{" in masked or "}" in masked:
        if masked.count("{") != masked.count("}"):
            errors.append("accolades d'interpolation déséquilibrées (`{` sans `}` ou `{{...}` incomplet)")
        elif re.search(r"\{\{[^{}]*\}(?!\})|(?<!\{)\{[^{}]*\}\}", prose_json_masked):
            errors.append("interpolation double-accolade mal fermée (`{{var}` ou `{var}}`)")

    return typed_tokens, errors


def check_translation_value_quality(
    rel_path: str,
    lineno: int,
    locale_code: str,
    key: str,
    value: Any,
    allowed: dict[int, set[str]],
) -> list[Violation]:
    """Check one translation entry for any 'truc moche'."""
    if is_line_allowed(allowed, lineno, "GUARD-I18N", "i18n-quality"):
        return []
    issues: list[Violation] = []

    if not isinstance(value, str):
        issues.append(
            Violation(
                file=rel_path,
                line=lineno,
                rule="GUARD-I18N",
                message=f"Clé `{key}` ({locale_code}) non-chaîne (`{type(value).__name__}`) — risquerait d'afficher `[object Object]`.",
                fix_hint="Remplacez la valeur par une chaîne traduite lisible.",
            )
        )
        return issues

    stripped = value.strip()
    if not stripped:
        issues.append(
            Violation(
                file=rel_path,
                line=lineno,
                rule="GUARD-I18N",
                message=f"Clé `{key}` ({locale_code}) vide ou composée uniquement d'espaces.",
                fix_hint="Renseignez une traduction humaine complète et non vide.",
            )
        )
        return issues

    if stripped == key:
        is_technical_key = ("." in key or "_" in key or ("-" in key and key.islower())) or (
            len(key) >= 6 and key.lower() not in SHORT_UNIVERSAL_WORDS and any(c.isupper() for c in key[1:])
        )
        if is_technical_key:
            issues.append(
                Violation(
                    file=rel_path,
                    line=lineno,
                    rule="GUARD-I18N",
                    message=f"Clé brute recopiée comme valeur dans `{locale_code}` : `\"{key}\": \"{stripped}\"`.",
                    fix_hint="Remplacez la clé technique brute par le vrai libellé traduit.",
                )
            )
            return issues

    if DOTTED_RAW_KEY_RE.match(stripped) and not stripped.endswith(KNOWN_DOTTED_NON_KEYS):
        issues.append(
            Violation(
                file=rel_path,
                line=lineno,
                rule="GUARD-I18N",
                message=f"Valeur ressemblant à une clé technique non traduite pour `{key}` ({locale_code}) : `\"{stripped}\"`.",
                fix_hint="Remplacez par un texte utilisateur naturel.",
            )
        )

    dm = UGLY_DEV_MARKERS_CS_RE.search(stripped) or UGLY_LOREM_RE.search(stripped)
    if dm or stripped.lower() == "null":
        bad_tok = dm.group(0) if dm else stripped
        issues.append(
            Violation(
                file=rel_path,
                line=lineno,
                rule="GUARD-I18N",
                message=f"Valeur de dev/cassée `{bad_tok}` détectée dans `{key}` ({locale_code}).",
                fix_hint="Remplacez ce marqueur temporaire/cassé par la vraie traduction finale.",
            )
        )

    mm = MOJIBAKE_RE.search(stripped)
    if mm:
        issues.append(
            Violation(
                file=rel_path,
                line=lineno,
                rule="GUARD-I18N",
                message=f"Encodage cassé / mojibake (`{mm.group(0)}`) détecté dans `{key}` ({locale_code}).",
                fix_hint="Corrigez l'encodage UTF-8 (accents, apostrophes, guillemets).",
            )
        )

    _, ph_errors = extract_placeholders(stripped)
    for err in ph_errors:
        issues.append(
            Violation(
                file=rel_path,
                line=lineno,
                rule="GUARD-I18N",
                message=f"Interpolation cassée dans `{key}` ({locale_code}) : {err}.",
                fix_hint="Corrigez les accolades d'interpolation (ex. `{{count}}`) afin qu'elles soient équilibrées.",
            )
        )

    em = DOUBLE_ESCAPED_ENTITY_RE.search(stripped)
    if em:
        issues.append(
            Violation(
                file=rel_path,
                line=lineno,
                rule="GUARD-I18N",
                message=f"Entité HTML double-échappée `{em.group(0)}` dans `{key}` ({locale_code}).",
                fix_hint="Utilisez le caractère UTF-8 direct au lieu d'une entité HTML double-échappée.",
            )
        )

    hm = RAW_HTML_IN_I18N_RE.search(stripped)
    if hm:
        issues.append(
            Violation(
                file=rel_path,
                line=lineno,
                rule="GUARD-I18N",
                message=f"Balise HTML brute/dangereuse `{hm.group(0)}>` détectée dans la traduction `{key}` ({locale_code}).",
                fix_hint="Gardez le texte pur dans les locales et gérez le balisage côté composant React/OVPT.",
            )
        )

    return issues


def load_locale_catalogs(
    file_loader: Any,
    all_repo_files: list[str],
    *,
    strict_parse_errors: list[Violation],
) -> list[LocaleCatalog]:
    json_groups: dict[str, dict[str, str]] = defaultdict(dict)
    props_groups: dict[str, dict[str, str]] = defaultdict(dict)

    for rel in all_repo_files:
        norm = normalize_rel(rel)
        if is_ignored_path(norm) or is_test_or_config_file(norm):
            continue
        p = Path(norm)
        parent = p.parent.as_posix()
        jm = LOCALE_JSON_RE.match(p.name)
        if jm and any(k in norm.lower() for k in ("locale", "i18n", "translation", "messages")):
            json_groups[parent][jm.group("code").lower()] = norm
            continue
        pm = LOCALE_PROPS_RE.match(p.name)
        if pm:
            props_groups[parent][pm.group("code").lower()] = norm

    catalogs: list[LocaleCatalog] = []

    for gdir, lang_files in sorted(json_groups.items()):
        leaves_map: dict[str, dict[str, Any]] = {}
        branches_map: dict[str, set[str]] = {}
        lines_map: dict[str, dict[str, int]] = {}
        valid_locales: dict[str, str] = {}
        for code, rel in sorted(lang_files.items()):
            raw = file_loader(rel)
            if raw is None:
                continue
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                strict_parse_errors.append(
                    Violation(
                        file=rel,
                        line=getattr(exc, "lineno", 1) or 1,
                        rule="GUARD-I18N",
                        message=f"Fichier locale JSON invalide : {exc.msg}.",
                        fix_hint="Corrigez la syntaxe JSON du fichier de traduction.",
                    )
                )
                continue
            if not isinstance(parsed, dict):
                strict_parse_errors.append(
                    Violation(
                        file=rel,
                        line=1,
                        rule="GUARD-I18N",
                        message="Un fichier locale JSON doit contenir un objet JSON racine `{ ... }`.",
                        fix_hint="Exportez un objet clé/valeur JSON valide.",
                    )
                )
                continue
            leaves, branches, klines = _flatten_json_with_lines(raw, parsed)
            valid_locales[code] = rel
            leaves_map[code] = leaves
            branches_map[code] = branches
            lines_map[code] = klines
        if valid_locales:
            catalogs.append(
                LocaleCatalog(
                    group_dir=gdir,
                    kind="json",
                    locales=valid_locales,
                    leaves=leaves_map,
                    branches=branches_map,
                    key_lines=lines_map,
                )
            )

    for gdir, lang_files in sorted(props_groups.items()):
        leaves_map = {}
        branches_map = {}
        lines_map = {}
        valid_locales = {}
        for code, rel in sorted(lang_files.items()):
            raw = file_loader(rel)
            if raw is None:
                continue
            leaves, klines = _parse_properties_file(raw)
            valid_locales[code] = rel
            leaves_map[code] = leaves
            branches_map[code] = set()
            lines_map[code] = klines
        if valid_locales:
            catalogs.append(
                LocaleCatalog(
                    group_dir=gdir,
                    kind="properties",
                    locales=valid_locales,
                    leaves=leaves_map,
                    branches=branches_map,
                    key_lines=lines_map,
                )
            )

    return catalogs


def check_locale_catalog_parity_and_quality(
    catalog: LocaleCatalog,
    staged_diffs: dict[str, FileDiff],
    file_loader: Any,
    *,
    strict: bool,
) -> list[Violation]:
    violations: list[Violation] = []
    codes = sorted(catalog.locales.keys())
    if len(codes) < 2:
        only_code = codes[0]
        rel = catalog.locales[only_code]
        if strict or rel in staged_diffs:
            missing_pair = "en" if only_code == "fr" else "fr"
            violations.append(
                Violation(
                    file=rel,
                    line=1,
                    rule="GUARD-I18N",
                    message=f"Fichier locale `{only_code}` orphelin dans `{catalog.group_dir}` (langue jumelle `{missing_pair}` absente).",
                    fix_hint=f"Créez la locale `{missing_pair}` correspondante avec 100 % des clés traduites.",
                )
            )
        return violations

    allow_by_code: dict[str, dict[int, set[str]]] = {}
    for code, rel in catalog.locales.items():
        raw = file_loader(rel) or ""
        chk = set(staged_diffs[rel].added_lines.keys()) if (not strict and rel in staged_diffs) else None
        alw, invalid = parse_escape_hatches(rel, raw, chk)
        allow_by_code[code] = alw
        violations.extend(invalid)

    all_keys: set[str] = set()
    for code in codes:
        all_keys.update(catalog.leaves[code].keys())

    # Exact line-based touched key identification (works cleanly for both flat AND nested JSON!)
    touched_keys_by_code: dict[str, set[str]] = defaultdict(set)
    for code, rel in catalog.locales.items():
        fd = staged_diffs.get(rel)
        if not fd:
            continue
        added_lns = set(fd.added_lines.keys())
        for k, ln in catalog.key_lines[code].items():
            if ln in added_lns:
                touched_keys_by_code[code].add(k)

    for key in sorted(all_keys):
        missing_in = [c for c in codes if key not in catalog.leaves[c]]
        if missing_in:
            present_codes = [c for c in codes if key in catalog.leaves[c]]
            anchor_code = next((c for c in present_codes if catalog.locales[c] in staged_diffs), present_codes[0])
            anchor_rel = catalog.locales[anchor_code]
            anchor_ln = catalog.key_lines[anchor_code].get(key, 1)
            if not is_line_allowed(allow_by_code[anchor_code], anchor_ln, "GUARD-I18N", "i18n-parity"):
                branch_conflict = [c for c in missing_in if key in catalog.branches[c]]
                if branch_conflict:
                    msg = (
                        f"Incohérence de structure i18n pour `{key}` : feuille dans `{anchor_code}` "
                        f"mais objet parent dans {', '.join(branch_conflict)}."
                    )
                else:
                    msg = (
                        f"Parité i18n rompue : la clé `{key}` existe dans `{anchor_code}` "
                        f"mais manque dans {', '.join(f'`{c}`' for c in missing_in)}."
                    )
                violations.append(
                    Violation(
                        file=anchor_rel,
                        line=anchor_ln,
                        rule="GUARD-I18N",
                        message=msg,
                        fix_hint=f"Ajoutez la traduction de `{key}` dans {', '.join(catalog.locales[c] for c in missing_in)}.",
                    )
                )
            continue

        # Syntax-typed placeholder parity across ALL N locales
        ph_by_code: dict[str, set[str]] = {}
        for code in codes:
            val = catalog.leaves[code][key]
            ph_by_code[code] = extract_placeholders(val)[0] if isinstance(val, str) else set()
        ref_code = "fr" if "fr" in ph_by_code else codes[0]
        ref_ph = ph_by_code[ref_code]
        for code in codes:
            if code == ref_code:
                continue
            if ph_by_code[code] != ref_ph:
                rel = catalog.locales[code]
                ln = catalog.key_lines[code].get(key, 1)
                if not is_line_allowed(allow_by_code[code], ln, "GUARD-I18N", "i18n-parity"):
                    missing_ph = sorted(ref_ph - ph_by_code[code])
                    extra_ph = sorted(ph_by_code[code] - ref_ph)
                    detail_parts = []
                    if missing_ph:
                        detail_parts.append(f"manquant(s) : {', '.join(missing_ph)}")
                    if extra_ph:
                        detail_parts.append(f"en trop : {', '.join(extra_ph)}")
                    violations.append(
                        Violation(
                            file=rel,
                            line=ln,
                            rule="GUARD-I18N",
                            message=(
                                f"Parité d'interpolation cassée pour `{key}` entre `{ref_code}` et `{code}` "
                                f"({'; '.join(detail_parts)})."
                            ),
                            fix_hint="Harmonisez exactement les variables et la syntaxe d'interpolation (`{{var}}` vs `{var}`) entre toutes les langues.",
                        )
                    )

        for code in codes:
            if not strict and key not in touched_keys_by_code[code]:
                continue
            rel = catalog.locales[code]
            ln = catalog.key_lines[code].get(key, 1)
            violations.extend(
                check_translation_value_quality(
                    rel, ln, code, key, catalog.leaves[code][key], allow_by_code[code]
                )
            )

    return violations


def _catalogs_for_file(rel_path: str, catalogs: list[LocaleCatalog]) -> list[LocaleCatalog]:
    norm = normalize_rel(rel_path)
    parts = norm.split("/")
    if len(parts) >= 2 and parts[0] == "apps":
        root_prefix = "/".join(parts[:2]) + "/"
    elif len(parts) >= 2:
        root_prefix = parts[0] + "/"
    else:
        root_prefix = ""

    matched = [c for c in catalogs if c.group_dir == norm or (root_prefix and c.group_dir.startswith(root_prefix))]
    if matched:
        return matched
    if not root_prefix or len(catalogs) <= 4:
        return [c for c in catalogs if c.kind != "inline-html"]
    return []


def _extract_scoped_translators(content: str) -> dict[str, str]:
    r"""Detect local prefix-scoped translator helpers like `const tr = (k) => translate(lang, \`app.copy.${k}\`)`."""
    scoped: dict[str, str] = {}
    for m in SCOPED_TR_RE.finditer(content):
        alias = m.group("alias") or m.group("alias2")
        pfx = m.group("pfx1") or m.group("pfx2") or m.group("pfx3")
        if alias and pfx:
            scoped[alias] = pfx.rstrip(".")
    return scoped


def _split_top_level_call_args(src: str, open_paren_pos: int) -> list[str]:
    """Extract top-level arguments of a JS/TS call starting right after `(`."""
    args: list[str] = []
    cur: list[str] = []
    depth = 0
    i = open_paren_pos
    n = len(src)
    while i < n:
        c = src[i]
        if c in ("'", '"', "`"):
            q = c
            cur.append(c)
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    cur.append(src[i])
                    cur.append(src[i + 1])
                    i += 2
                    continue
                cur.append(src[i])
                i += 1
                if src[i - 1] == q:
                    break
            continue
        if c in "([{":
            depth += 1
            cur.append(c)
        elif c in ")]}":
            if c == ")" and depth == 0:
                args.append("".join(cur).strip())
                return args
            depth = max(0, depth - 1)
            cur.append(c)
        elif c == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    return args


def _parse_single_string_literal(expr: str) -> str | None:
    s = expr.strip()
    if len(s) >= 2 and s[0] in ("'", '"') and s[-1] == s[0]:
        q = s[0]
        k = 1
        while k < len(s) - 1:
            if s[k] == "\\" and k + 1 < len(s) - 1:
                k += 2
                continue
            if s[k] == q:
                return None
            k += 1
        return s[1:-1]
    return None


def _extract_translation_calls_file(
    cleaned_src: str, scoped_map: dict[str, str], is_html: bool
) -> list[tuple[int, int, str]]:
    """Extract `(start_line, end_line, resolved_key)` for all static translation calls (including multiline calls)."""
    results: list[tuple[int, int, str]] = []
    if is_html:
        for m in DATA_I18N_ATTR_RE.finditer(cleaned_src):
            ln = cleaned_src[: m.start()].count("\n") + 1
            end_ln = cleaned_src[: m.end()].count("\n") + 1
            results.append((ln, end_ln, m.group("key")))
        return results

    for m in TRANS_CALL_1ARG_RE.finditer(cleaned_src):
        ln = cleaned_src[: m.start()].count("\n") + 1
        end_ln = cleaned_src[: m.end()].count("\n") + 1
        fn = m.group("fn")
        raw_key = m.group("key")
        if fn in scoped_map:
            pfx = scoped_map[fn]
            resolved = raw_key if raw_key.startswith(f"{pfx}.") else f"{pfx}.{raw_key}"
            results.append((ln, end_ln, resolved))
        else:
            results.append((ln, end_ln, raw_key))

    for m in TRANS_CALL_TRANSLATE_START_RE.finditer(cleaned_src):
        ln = cleaned_src[: m.start()].count("\n") + 1
        args = _split_top_level_call_args(cleaned_src, m.end())
        if not args:
            continue
        arg_lines = sum(a.count("\n") for a in args[:2])
        end_ln = ln + arg_lines
        arg0_str = _parse_single_string_literal(args[0])
        if arg0_str is not None:
            if re.match(r"^[a-z]{2}(?:-[A-Z]{2})?$", arg0_str):
                if len(args) >= 2:
                    arg1_str = _parse_single_string_literal(args[1])
                    if arg1_str is not None:
                        results.append((ln, end_ln, arg1_str))
            else:
                results.append((ln, end_ln, arg0_str))
        else:
            if len(args) >= 2:
                arg1_str = _parse_single_string_literal(args[1])
                if arg1_str is not None:
                    results.append((ln, end_ln, arg1_str))

    for m in FORMAT_MSG_RE.finditer(cleaned_src):
        ln = cleaned_src[: m.start()].count("\n") + 1
        end_ln = cleaned_src[: m.end()].count("\n") + 1
        results.append((ln, end_ln, m.group("key")))

    return results


def _is_translatable_human_text(text: str) -> bool:
    """Smart anti-false-positive filter for hardcoded JSX human UI copy."""
    # Strip HTML entities (`&times;`, `&mdash;`, `&nbsp;`, `&#x2713;`) first!
    no_entities = HTML_ENTITY_RE.sub(" ", text)
    cleaned = re.sub(r"\s+", " ", no_entities).strip()
    if not cleaned:
        return False
    if re.match(r"^(?:https?://|mailto:|tel:|/[A-Za-z0-9_./-]+$)", cleaned, re.I):
        return False
    if "{" in cleaned or "}" in cleaned:
        return False
    if re.match(r"^-{3,}\s*(?:BEGIN|END)\b", cleaned):
        return False
    if (cleaned.startswith("^") and cleaned.endswith("$")) or any(tok in cleaned for tok in ("(.+)", ".*", "[]", "::", "=>")):
        return False
    letters = re.findall(r"[A-Za-zÀ-ÖØ-öø-ÿ]", cleaned)
    if len(letters) < 2:
        return False
    if " " not in cleaned:
        if "_" in cleaned or re.match(r"^[a-z0-9]+(?:-[a-z0-9]+)+$", cleaned):
            return False
        if re.match(r"^v?\d+(?:\.\d+)+[a-z0-9-]*$", cleaned, re.I):
            return False
        if re.match(r"^\d+(?:[.,]\d+)?\s*(?:%|px|rem|em|ms|s|kb|mb|gb|tb|kib|mib|gib|hz|fps)$", cleaned, re.I):
            return False
    words = re.findall(r"[A-Za-zÀ-ÖØ-öø-ÿ0-9-]+", cleaned)
    if not words:
        return False
    non_exempt_words = []
    for w in words:
        wl = w.lower()
        if wl in ALLOWED_LITERAL_TEXT_TOKENS:
            continue
        if w.isdigit() or re.match(r"^\d+(?:ms|px|s|h|min|gb|mb|kb|gib|mib|kib|x)$", wl):
            continue
        if len(w) == 1 or (w.isupper() and len(w) <= 4):
            continue
        non_exempt_words.append(w)
    return len(non_exempt_words) > 0


def _check_hardcoded_jsx_text(
    rel_path: str,
    content: str,
    tags: list[OpeningTag],
    added_lines: set[int] | None,
    allowed: dict[int, set[str]],
    *,
    strict: bool,
) -> list[Violation]:
    """Detect hardcoded human UI copy in JSX text nodes (including after `<Icon />`, `</Tag>`, `{expr}`) and visible attrs."""
    violations: list[Violation] = []
    cleaned = strip_js_ts_comments(content)
    skip_text_tags = frozenset({"script", "style", "code", "pre", "kbd", "samp", "svg", "path"})

    def _emit_if_human(raw_text: str, start_pos: int, container_name: str) -> None:
        if not raw_text.strip():
            return
        lead_ws = len(raw_text) - len(raw_text.lstrip())
        text_line = cleaned[: start_pos + lead_ws].count("\n") + 1
        if not strict and added_lines is not None and text_line not in added_lines:
            return
        if is_line_allowed(allowed, text_line, "GUARD-I18N", "i18n-text"):
            return
        if re.search(r"(?:=>|===|!==|\breturn\b|\bconst\b|\blet\b|\bfunction\b|;\s*$)", raw_text):
            return
        if _is_translatable_human_text(raw_text):
            snippet = re.sub(r"\s+", " ", raw_text).strip()[:60]
            violations.append(
                Violation(
                    file=rel_path,
                    line=text_line,
                    rule="GUARD-I18N",
                    message=f"Texte UI humain en dur non traduit dans `<{container_name}>` : `\"{snippet}\"`.",
                    fix_hint="Externalisez ce libellé via `t('...')` et traduisez-le dans toutes les locales (`fr.json`, `en.json`, ...).",
                )
            )

    # Track tag spans to inspect text children inside non-self-closing JSX containers
    for tag in tags:
        tag_range = range(tag.start_line, tag.end_line + 1)
        tag_checked = strict or added_lines is None or any(ln in added_lines for ln in tag_range)

        _, tr_attr = get_tag_attr(tag, "translate")
        if (tr_attr or "").lower() == "no":
            continue

        # 1. Visible literal attributes (`placeholder`, `title`, `aria-label`, `alt`)
        if tag_checked and not is_line_allowed(allowed, tag_range, "GUARD-I18N", "i18n-text"):
            for attr in VISIBLE_UI_ATTRS:
                kind, val = get_tag_attr(tag, attr)
                if kind == "static" and val is not None:
                    if attr == "alt" and val.strip() == "":
                        continue
                    if _is_translatable_human_text(val):
                        violations.append(
                            Violation(
                                file=rel_path,
                                line=tag.start_line,
                                rule="GUARD-I18N",
                                message=f"Texte UI en dur dans `{attr}=\"{val[:60]}\"` sur `<{tag.name}>`.",
                                fix_hint=f"Remplacez par `{attr}={{t('...')}}` et ajoutez la clé dans toutes les locales.",
                            )
                        )

        # 2. Scan direct child text segments of this container up to its matching `</tag.name>`
        if tag.is_self_closing or tag.name.lower() in skip_text_tags:
            continue
        pos = tag.end_offset
        if pos >= len(cleaned) or pos <= 0:
            continue

        # Walk child content at depth 0 of THIS container until matching `</tag.name>`
        n = len(cleaned)
        i = pos
        child_depth = 0
        seg_start = i
        close_sig = f"</{tag.name}>"
        steps = 0
        while i < n and steps < 8000:
            steps += 1
            c = cleaned[i]
            if c == "{":
                if child_depth == 0 and i > seg_start:
                    _emit_if_human(cleaned[seg_start:i], seg_start, tag.name)
                # Skip balanced `{...}` JSX expression
                b_depth = 0
                while i < n:
                    bc = cleaned[i]
                    if bc in ("'", '"', "`"):
                        q = bc
                        i += 1
                        while i < n:
                            if cleaned[i] == "\\" and i + 1 < n:
                                i += 2
                                continue
                            if cleaned[i] == "\n" and q != "`":
                                i += 1
                                break
                            i += 1
                            if cleaned[i - 1] == q:
                                break
                        continue
                    if bc == "{":
                        b_depth += 1
                    elif bc == "}":
                        b_depth -= 1
                        if b_depth == 0:
                            i += 1
                            break
                    i += 1
                seg_start = i
                continue
            if c == "<":
                if child_depth == 0 and i > seg_start:
                    _emit_if_human(cleaned[seg_start:i], seg_start, tag.name)
                if cleaned.startswith(close_sig, i) and child_depth == 0:
                    break
                if cleaned.startswith("</", i):
                    end_gt = cleaned.find(">", i + 2)
                    if end_gt == -1:
                        break
                    if child_depth == 0:
                        break
                    child_depth -= 1
                    i = end_gt + 1
                    seg_start = i
                    continue
                # Nested opening tag (skip until its matching `>` or `/>`)
                if i + 1 < n and cleaned[i + 1].isalpha():
                    j = i + 1
                    bd = 0
                    self_c = False
                    while j < n:
                        tc = cleaned[j]
                        if tc in ("'", '"', "`"):
                            q = tc
                            j += 1
                            while j < n:
                                if cleaned[j] == "\\" and j + 1 < n:
                                    j += 2
                                    continue
                                if cleaned[j] == "\n" and q != "`":
                                    j += 1
                                    break
                                j += 1
                                if cleaned[j - 1] == q:
                                    break
                            continue
                        if tc == "{":
                            bd += 1
                        elif tc == "}":
                            bd = max(0, bd - 1)
                        elif bd == 0:
                            if tc == "/" and j + 1 < n and cleaned[j + 1] == ">":
                                self_c = True
                                j += 2
                                break
                            if tc == ">":
                                j += 1
                                break
                        j += 1
                    if not self_c:
                        child_depth += 1
                    i = j
                    seg_start = i
                    continue
            i += 1

    return violations


def check_guard_i18n_code(
    rel_path: str,
    content: str,
    file_diff: FileDiff | None,
    tags: list[OpeningTag],
    catalogs: list[LocaleCatalog],
    allowed: dict[int, set[str]],
    file_loader: Any,
    *,
    strict: bool,
    require_i18n: bool = False,
) -> list[Violation]:
    ext = Path(rel_path).suffix.lower()
    if ext not in (FRONT_CODE_EXTS | frozenset({".html", ".ftl"})):
        return []

    violations: list[Violation] = []
    added_lines = set(file_diff.added_lines.keys()) if file_diff is not None else None
    is_html = ext in (".html", ".ftl")
    is_bootstrap = bool(I18N_BOOTSTRAP_FILE_RE.search(normalize_rel(rel_path)))

    cleaned = strip_html_comments(content) if is_html else strip_js_ts_comments(content)
    lines = cleaned.splitlines()

    # 1. Zero binary FR/EN ternaries (always enforced across ALL 8 repos!)
    if not is_bootstrap:
        for lineno, line_txt in enumerate(lines, start=1):
            if not strict and added_lines is not None and lineno not in added_lines:
                continue
            if is_line_allowed(allowed, lineno, "GUARD-I18N", "i18n-ternary"):
                continue
            if FR_EN_TERNARY_RE.search(line_txt) and not LANG_CODE_ONLY_TERNARY_RE.search(line_txt):
                violations.append(
                    Violation(
                        file=rel_path,
                        line=lineno,
                        rule="GUARD-I18N",
                        message="Ternaire binaire FR/EN détecté (interdit pour l'extensibilité multi-langues).",
                        fix_hint="Supprimez le ternaire `locale === 'fr' ? ... : ...` et utilisez une clé `t('...')` dans les fichiers de locales.",
                    )
                )

    file_catalogs = list(_catalogs_for_file(rel_path, catalogs))
    if is_html:
        inline_cat = _extract_inline_html_i18n(rel_path, content)
        if inline_cat:
            file_catalogs.insert(0, inline_cat)
            if strict or (file_diff is not None and bool(file_diff.added_lines)):
                violations.extend(
                    check_locale_catalog_parity_and_quality(
                        inline_cat,
                        {rel_path: file_diff} if file_diff is not None else {},
                        lambda _p: content,
                        strict=strict,
                    )
                )

    # 2. Key existence, leaf resolution & anti-moche quality on every key used in diff (multiline-aware!)
    if file_catalogs:
        scoped_map = {} if is_html else _extract_scoped_translators(cleaned)
        locale_allow_cache: dict[str, dict[int, set[str]]] = {}

        def _get_loc_allowed(loc_rel: str) -> dict[int, set[str]]:
            if loc_rel not in locale_allow_cache:
                raw_loc = content if loc_rel == rel_path else (file_loader(loc_rel) or "")
                alw, _ = parse_escape_hatches(loc_rel, raw_loc, set())
                locale_allow_cache[loc_rel] = alw
            return locale_allow_cache[loc_rel]

        checked_keys_cache: set[tuple[int, str]] = set()
        for start_ln, end_ln, key in _extract_translation_calls_file(cleaned, scoped_map, is_html):
            call_range = range(start_ln, end_ln + 1)
            if not strict and added_lines is not None and not any(ln in added_lines for ln in call_range):
                continue
            if is_line_allowed(allowed, call_range, "GUARD-I18N", "i18n-key"):
                continue
            lineno = start_ln
            if (lineno, key) in checked_keys_cache:
                continue
            checked_keys_cache.add((lineno, key))

            matched_cat: LocaleCatalog | None = None
            branch_cat: LocaleCatalog | None = None
            for cat in file_catalogs:
                if any(key in cat.leaves[c] for c in cat.locales):
                    matched_cat = cat
                    break
                if any(key in cat.branches[c] for c in cat.locales):
                    branch_cat = cat

            if matched_cat is None:
                if branch_cat is not None:
                    violations.append(
                        Violation(
                            file=rel_path,
                            line=lineno,
                            rule="GUARD-I18N",
                            message=f"La clé i18n `{key}` pointe vers un objet parent et non une chaîne feuille (afficherait `[object Object]` ou la clé brute).",
                            fix_hint="Ciblez une clé feuille complète (ex. `nav.settings.title`).",
                        )
                    )
                else:
                    loc_list = ", ".join(sorted({c for cat in file_catalogs for c in cat.locales}))
                    violations.append(
                        Violation(
                            file=rel_path,
                            line=lineno,
                            rule="GUARD-I18N",
                            message=f"Clé i18n `{key}` introuvable dans les locales ({loc_list}).",
                            fix_hint=f"Ajoutez `{key}` dans tous les fichiers de locales ({loc_list}) ou corrigez la faute de frappe.",
                        )
                    )
                continue

            codes = sorted(matched_cat.locales.keys())
            missing_in = [c for c in codes if key not in matched_cat.leaves[c]]
            if missing_in:
                branch_in = [c for c in missing_in if key in matched_cat.branches[c]]
                if branch_in:
                    violations.append(
                        Violation(
                            file=rel_path,
                            line=lineno,
                            rule="GUARD-I18N",
                            message=f"La clé `{key}` est un objet parent dans {', '.join(f'`{c}`' for c in branch_in)} (risque `[object Object]`).",
                            fix_hint="Remplacez par une chaîne feuille identique dans toutes les langues.",
                        )
                    )
                else:
                    violations.append(
                        Violation(
                            file=rel_path,
                            line=lineno,
                            rule="GUARD-I18N",
                            message=f"Clé i18n `{key}` absente dans {', '.join(f'`{c}`' for c in missing_in)} ({', '.join(matched_cat.locales[c] for c in missing_in)}).",
                            fix_hint=f"Ajoutez la traduction de `{key}` dans toutes les langues ({', '.join(codes)}).",
                        )
                    )
                continue

            ph_sets: dict[str, set[str]] = {}
            for c in codes:
                val = matched_cat.leaves[c][key]
                loc_rel = matched_cat.locales[c]
                loc_ln = matched_cat.key_lines[c].get(key, 1)
                q_issues = check_translation_value_quality(
                    loc_rel, loc_ln, c, key, val, _get_loc_allowed(loc_rel)
                )
                for qi in q_issues:
                    violations.append(
                        Violation(
                            file=rel_path,
                            line=lineno,
                            rule="GUARD-I18N",
                            message=f"Clé `{key}` appelée ici mais traduction cassée/moche ({loc_rel}:{loc_ln}) — {qi.message}",
                            fix_hint=qi.fix_hint,
                        )
                    )
                if isinstance(val, str):
                    ph_sets[c], _ = extract_placeholders(val)
            if len(ph_sets) >= 2:
                ref_c = "fr" if "fr" in ph_sets else codes[0]
                for c in codes:
                    if c != ref_c and ph_sets.get(c) != ph_sets.get(ref_c):
                        violations.append(
                            Violation(
                                file=rel_path,
                                line=lineno,
                                rule="GUARD-I18N",
                                message=(
                                    f"Clé `{key}` appelée ici mais variables/syntaxe d'interpolation divergentes entre "
                                    f"`{ref_c}` ({sorted(ph_sets[ref_c])}) et `{c}` ({sorted(ph_sets[c])})."
                                ),
                                fix_hint="Harmonisez les variables et la syntaxe d'interpolation entre toutes les locales.",
                            )
                        )

    # 3. Hardcoded human UI text in JSX/TSX
    if ext in (".tsx", ".jsx") and not is_bootstrap and (file_catalogs or require_i18n):
        violations.extend(
            _check_hardcoded_jsx_text(rel_path, content, tags, added_lines, allowed, strict=strict)
        )

    return violations


# ---------------------------------------------------------------------------
# Orchestration & Modes (`pre-commit`, `check`, `replay-commit`, `audit-locales`)
# ---------------------------------------------------------------------------


def audit_changes(
    target_files: list[str],
    diffs: dict[str, FileDiff],
    file_loader: Any,
    locale_repo_files: list[str],
    *,
    strict: bool = False,
    require_i18n: bool = False,
    explicit_file_scope: bool = False,
) -> list[Violation]:
    front_targets = [normalize_rel(f) for f in target_files if is_front_file(f)]
    if not front_targets:
        return []

    violations: list[Violation] = []
    catalogs = load_locale_catalogs(file_loader, locale_repo_files, strict_parse_errors=violations)

    target_set = set(front_targets)
    for cat in catalogs:
        touches_cat = any(rel in target_set for rel in cat.locales.values())
        if touches_cat or (strict and not explicit_file_scope):
            violations.extend(
                check_locale_catalog_parity_and_quality(cat, diffs, file_loader, strict=strict)
            )

    for rel in front_targets:
        if is_locale_file(rel) or is_test_or_config_file(rel):
            continue
        content = file_loader(rel)
        if content is None:
            continue
        # Distinguish `strict=True` (None) from `strict=False` with empty text diff (chmod-only)
        fdiff: FileDiff | None = None if strict else diffs.get(rel, FileDiff(path=rel, added_lines={}, removed_lines=[]))
        checked_lines = None if strict else set(fdiff.added_lines.keys())

        allowed, invalid_escapes = parse_escape_hatches(rel, content, checked_lines)
        violations.extend(invalid_escapes)

        ext = Path(rel).suffix.lower()
        tags: list[OpeningTag] = []
        if ext in FRONT_MARKUP_EXTS:
            tags = parse_opening_tags(content, is_html=(ext in (".html", ".ftl")))

        violations.extend(check_guard_testid(rel, content, fdiff, tags, allowed, strict=strict))
        violations.extend(check_guard_raw_html(rel, content, fdiff, tags, allowed, strict=strict))
        violations.extend(check_guard_ovpt_colors(rel, content, fdiff, allowed, strict=strict))
        violations.extend(
            check_guard_i18n_code(
                rel,
                content,
                fdiff,
                tags,
                catalogs,
                allowed,
                file_loader,
                strict=strict,
                require_i18n=require_i18n,
            )
        )

    seen: set[tuple[str, int, str, str]] = set()
    unique: list[Violation] = []
    for v in violations:
        key = (v.file, v.line, v.rule, v.message)
        if key not in seen:
            seen.add(key)
            unique.append(v)
    return unique


def _batch_read_git_blobs(repo_root: Path, specs: list[str]) -> dict[str, str | None]:
    """Read many git objects (`:<path>` or `<sha>:<path>`) in ONE `git cat-file --batch` call."""
    if not specs:
        return {}
    unique_specs = list(dict.fromkeys(specs))
    proc = subprocess.run(
        ["git", *GIT_SAFE_CONFIG, "-C", str(repo_root), "cat-file", "--batch"],
        input=("\n".join(unique_specs) + "\n").encode("utf-8"),
        capture_output=True,
    )
    if proc.returncode != 0:
        return {}
    raw = proc.stdout
    out: dict[str, str | None] = {}
    pos = 0
    total = len(raw)
    for spec in unique_specs:
        nl = raw.find(b"\n", pos)
        if nl == -1:
            break
        header = raw[pos:nl].decode("utf-8", errors="replace")
        pos = nl + 1
        if header.endswith(" missing"):
            out[spec] = None
            continue
        parts = header.split()
        if len(parts) < 3 or not parts[2].isdigit():
            out[spec] = None
            continue
        size = int(parts[2])
        blob = raw[pos : pos + size]
        pos += size + 1
        out[spec] = blob.decode("utf-8", errors="replace") if pos <= total + 1 else None
    return out


def _list_repo_files_at_index(repo_root: Path, *, locales_only: bool = False) -> list[str]:
    if locales_only:
        proc = run_git(
            repo_root,
            "ls-files",
            "--",
            "*locales/*.json",
            "*i18n/*.json",
            "*i18n/*/*.json",
            "*messages/*.json",
            "*translations/*.json",
            "*messages_*.properties",
        )
    else:
        proc = run_git(repo_root, "ls-files")
    if proc.returncode != 0:
        return []
    return [normalize_rel(ln) for ln in proc.stdout.splitlines() if ln.strip()]


def handle_pre_commit(repo_root: Path, *, strict: bool = False) -> int:
    if not is_ovpt_repo(repo_root):
        return 0
    if is_merge_or_rebase_in_progress(repo_root):
        return 0

    staged_proc = subprocess.run(
        [
            "git",
            *GIT_SAFE_CONFIG,
            "-C",
            str(repo_root),
            "diff",
            "--cached",
            "--no-ext-diff",
            "--no-color",
            "--name-only",
            "--diff-filter=ACMR",
            "-z",
        ],
        capture_output=True,
    )
    if staged_proc.returncode != 0 or not staged_proc.stdout:
        return 0
    staged_files = [
        normalize_rel(raw.decode("utf-8", errors="replace"))
        for raw in staged_proc.stdout.split(b"\0")
        if raw
    ]
    front_staged = [f for f in staged_files if is_front_file(f)]
    if not front_staged:
        return 0

    diff_proc = run_git(repo_root, "diff", "--cached", "--no-ext-diff", "--no-color", "-U0", "--", *front_staged)
    diffs = parse_unified_diff(diff_proc.stdout)

    needs_locales = any(
        is_locale_file(f)
        or (not is_test_or_config_file(f) and Path(f).suffix.lower() in (FRONT_CODE_EXTS | frozenset({".html", ".ftl"})))
        for f in front_staged
    )
    locale_candidates = (
        sorted(set(_list_repo_files_at_index(repo_root, locales_only=True)) | {f for f in staged_files if is_locale_file(f)})
        if needs_locales
        else []
    )
    preload_paths = sorted(set(front_staged) | set(locale_candidates))
    batch_blobs = _batch_read_git_blobs(repo_root, [f":{p}" for p in preload_paths])
    blob_cache: dict[str, str | None] = {p: batch_blobs.get(f":{p}") for p in preload_paths}

    def load_staged_or_index(rel: str) -> str | None:
        norm = normalize_rel(rel)
        if norm in blob_cache and blob_cache[norm] is not None:
            return blob_cache[norm]
        fp = repo_root / norm
        if fp.is_file():
            blob_cache[norm] = fp.read_text(encoding="utf-8", errors="replace")
            return blob_cache[norm]
        p = run_git(repo_root, "show", f":{norm}")
        blob_cache[norm] = p.stdout if p.returncode == 0 else None
        return blob_cache[norm]

    violations = audit_changes(
        front_staged,
        diffs,
        load_staged_or_index,
        locale_candidates,
        strict=strict,
    )
    return _report_violations(violations, mode="pre-commit")


def handle_check(
    repo_root: Path,
    files: list[str] | None,
    *,
    strict: bool = True,
    as_json: bool = False,
    require_i18n: bool = False,
) -> int:
    if is_nubi_repo(repo_root):
        if as_json:
            print(json.dumps({"ok": True, "skipped": "nubi-isolated", "violations": []}))
        return 0

    explicit_scope = bool(files)
    all_files = _list_repo_files_at_index(repo_root)
    if not all_files:
        all_files = [
            normalize_rel(p.relative_to(repo_root).as_posix())
            for p in repo_root.rglob("*")
            if p.is_file() and not is_ignored_path(p.relative_to(repo_root).as_posix())
        ]

    target_files = [normalize_rel(f) for f in files] if files else all_files
    locale_files = [f for f in all_files if is_locale_file(f)]
    cache: dict[str, str | None] = {}

    def load_disk(rel: str) -> str | None:
        norm = normalize_rel(rel)
        if norm in cache:
            return cache[norm]
        fp = repo_root / norm
        cache[norm] = fp.read_text(encoding="utf-8", errors="replace") if fp.is_file() else None
        return cache[norm]

    violations = audit_changes(
        target_files,
        {},
        load_disk,
        locale_files,
        strict=strict,
        require_i18n=require_i18n,
        explicit_file_scope=explicit_scope,
    )
    if as_json:
        print(
            json.dumps(
                {
                    "ok": len(violations) == 0,
                    "repo": repo_root.name,
                    "count": len(violations),
                    "violations": [v.__dict__ for v in violations],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if not violations else 1
    return _report_violations(violations, mode="check")


def _list_locale_files_at_ref(repo_root: Path, ref: str, *, include_standalone_html: bool = False) -> list[str]:
    """List locale files from exact `ref` tree (fast path via index when `ref` equals HEAD)."""
    head_sha = run_git(repo_root, "rev-parse", "--verify", "HEAD").stdout.strip()
    ref_sha = run_git(repo_root, "rev-parse", "--verify", ref).stdout.strip()
    if head_sha and ref_sha and head_sha == ref_sha:
        files = _list_repo_files_at_index(repo_root, locales_only=True)
        if include_standalone_html:
            hp = run_git(repo_root, "ls-files", "--", "vps-demo/site/*.html")
            files.extend(normalize_rel(ln) for ln in hp.stdout.splitlines() if ln.strip())
        return sorted(set(files))
    proc = run_git(repo_root, "ls-tree", "-r", "--name-only", ref)
    if proc.returncode != 0:
        return []
    out: list[str] = []
    for raw_ln in proc.stdout.splitlines():
        norm = normalize_rel(raw_ln)
        if is_locale_file(norm) or (include_standalone_html and is_standalone_theme_html(norm)):
            out.append(norm)
    return sorted(set(out))


def handle_replay_commit(repo_root: Path, sha: str, *, as_json: bool = False) -> int:
    """Read-only simulation of pre-commit ratchet guard on a historical commit `sha`."""
    if is_nubi_repo(repo_root):
        return 0
    t0 = time.monotonic()
    has_parent = run_git(repo_root, "rev-parse", "--verify", f"{sha}^").returncode == 0
    if has_parent:
        names_proc = run_git(repo_root, "diff", "--no-ext-diff", "--no-color", "--name-only", "--diff-filter=ACMR", f"{sha}^", sha)
    else:
        names_proc = run_git(repo_root, "diff-tree", "--no-commit-id", "--name-only", "-r", "--diff-filter=ACMR", sha)
    changed = [normalize_rel(ln) for ln in names_proc.stdout.splitlines() if ln.strip()]
    front_changed = [f for f in changed if is_front_file(f)]
    if not front_changed:
        elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
        if as_json:
            print(
                json.dumps(
                    {
                        "ok": True,
                        "repo": repo_root.name,
                        "sha": sha,
                        "front_files": 0,
                        "elapsed_ms": elapsed_ms,
                        "count": 0,
                        "violations": [],
                    }
                )
            )
        return 0

    if has_parent:
        diff_proc = run_git(repo_root, "diff", "--no-ext-diff", "--no-color", "-U0", f"{sha}^", sha, "--", *front_changed)
    else:
        diff_proc = run_git(repo_root, "show", "--no-ext-diff", "--no-color", "--format=", "-U0", sha, "--", *front_changed)
    diffs = parse_unified_diff(diff_proc.stdout)

    needs_locales = any(
        is_locale_file(f)
        or (not is_test_or_config_file(f) and Path(f).suffix.lower() in (FRONT_CODE_EXTS | frozenset({".html", ".ftl"})))
        for f in front_changed
    )
    locale_files = (
        sorted(
            set(_list_locale_files_at_ref(repo_root, sha))
            | {f for f in front_changed if is_locale_file(f)}
        )
        if needs_locales
        else []
    )

    preload = sorted(set(front_changed) | set(locale_files))
    batch = _batch_read_git_blobs(repo_root, [f"{sha}:{p}" for p in preload])
    cache: dict[str, str | None] = {p: batch.get(f"{sha}:{p}") for p in preload}

    def load_at_sha(rel: str) -> str | None:
        norm = normalize_rel(rel)
        if norm in cache:
            return cache[norm]
        p = run_git(repo_root, "show", f"{sha}:{norm}")
        cache[norm] = p.stdout if p.returncode == 0 else None
        return cache[norm]

    violations = audit_changes(front_changed, diffs, load_at_sha, locale_files, strict=False)
    elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
    if as_json:
        print(
            json.dumps(
                {
                    "ok": len(violations) == 0,
                    "repo": repo_root.name,
                    "sha": sha,
                    "front_files": len(front_changed),
                    "elapsed_ms": elapsed_ms,
                    "count": len(violations),
                    "violations": [v.__dict__ for v in violations],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if not violations else 1
    return _report_violations(violations, mode=f"replay:{sha[:8]}")


def handle_audit_locales(repo_root: Path, ref: str | None = None, *, as_json: bool = False) -> int:
    """Strict full-file audit of ALL locale catalogs at `ref` (default working tree)."""
    if is_nubi_repo(repo_root):
        return 0
    t0 = time.monotonic()
    violations: list[Violation] = []

    if ref:
        all_files = _list_locale_files_at_ref(repo_root, ref, include_standalone_html=True)
        batch = _batch_read_git_blobs(repo_root, [f"{ref}:{p}" for p in all_files])
        cache: dict[str, str | None] = {p: batch.get(f"{ref}:{p}") for p in all_files}

        def loader(rel: str) -> str | None:
            norm = normalize_rel(rel)
            if norm not in cache:
                p = run_git(repo_root, "show", f"{ref}:{norm}")
                cache[norm] = p.stdout if p.returncode == 0 else None
            return cache[norm]
    else:
        locale_files = _list_repo_files_at_index(repo_root, locales_only=True)
        html_proc = run_git(repo_root, "ls-files", "--", "vps-demo/site/*.html")
        standalone_htmls = [normalize_rel(ln) for ln in html_proc.stdout.splitlines() if ln.strip()]
        all_files = sorted(
            {p for p in (*locale_files, *standalone_htmls) if is_locale_file(p) or is_standalone_theme_html(p)}
        )
        cache = {}

        def loader(rel: str) -> str | None:
            norm = normalize_rel(rel)
            if norm not in cache:
                fp = repo_root / norm
                cache[norm] = fp.read_text(encoding="utf-8", errors="replace") if fp.is_file() else None
            return cache[norm]

    catalogs = load_locale_catalogs(loader, all_files, strict_parse_errors=violations)
    for rel in all_files:
        if is_standalone_theme_html(rel):
            raw = loader(rel)
            if raw:
                ic = _extract_inline_html_i18n(rel, raw)
                if ic:
                    catalogs.append(ic)

    for cat in catalogs:
        violations.extend(check_locale_catalog_parity_and_quality(cat, {}, loader, strict=True))

    elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
    if as_json:
        print(
            json.dumps(
                {
                    "ok": len(violations) == 0,
                    "repo": repo_root.name,
                    "ref": ref or "working-tree",
                    "catalogs": [
                        {
                            "group_dir": c.group_dir,
                            "kind": c.kind,
                            "locales": sorted(c.locales.keys()),
                            "keys": {code: len(c.leaves[code]) for code in sorted(c.locales.keys())},
                        }
                        for c in catalogs
                    ],
                    "elapsed_ms": elapsed_ms,
                    "count": len(violations),
                    "violations": [v.__dict__ for v in violations],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if not violations else 1
    return _report_violations(violations, mode="audit-locales")


def _report_violations(violations: list[Violation], *, mode: str) -> int:
    if not violations:
        return 0
    by_rule: dict[str, int] = defaultdict(int)
    for v in violations:
        by_rule[v.rule] += 1
    summary = ", ".join(f"{r}: {c}" for r, c in sorted(by_rule.items()))
    print(
        f"[OVPT Front Guard · {mode}] COMMIT BLOQUÉ — {len(violations)} violation(s) détectée(s) ({summary}) :",
        file=sys.stderr,
    )
    for v in violations[:40]:
        print(v.format_fr(), file=sys.stderr)
    if len(violations) > 40:
        print(f"  ... et {len(violations) - 40} autre(s) violation(s) masquée(s).", file=sys.stderr)
    print(
        "Aide : corrigez les points ci-dessus. Pour un cas exceptionnel légitime et auditable uniquement, "
        "ajoutez en commentaire sur la ligne (ou juste au-dessus) : `ovpt-front-guard-allow: <rule-id> <justification obligatoire>`.",
        file=sys.stderr,
    )
    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="OVPT Global Frontend Pre-Commit & CI Mirror Guard (M330)")
    sub = p.add_subparsers(dest="command", required=True)

    pc = sub.add_parser("pre-commit", help="Run staged-diff ratchet guard (default git hook mode)")
    pc.add_argument("--strict", action="store_true", help="Audit full contents of staged front/locale files")
    pc.add_argument("--repo-root", default=None)

    ck = sub.add_parser("check", help="Run full-file audit (CI Gate G8 mirror)")
    ck.add_argument("--strict", action=argparse.BooleanOptionalAction, default=True)
    ck.add_argument("--files", nargs="*", default=None)
    ck.add_argument("--repo-root", default=None)
    ck.add_argument("--require-i18n", action="store_true")
    ck.add_argument("--json", action="store_true")

    rp = sub.add_parser("replay-commit", help="Read-only pre-commit ratchet replay on a historical commit SHA")
    rp.add_argument("sha", help="Commit SHA to replay")
    rp.add_argument("--repo-root", default=None)
    rp.add_argument("--json", action="store_true")

    al = sub.add_parser("audit-locales", help="Strict full audit of all locale catalogs in a repository")
    al.add_argument("--ref", default=None, help="Optional Git ref (e.g. origin/main) for read-only inspection")
    al.add_argument("--repo-root", default=None)
    al.add_argument("--json", action="store_true")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    repo_root = resolve_repo_root(getattr(args, "repo_root", None))
    if repo_root is None:
        return 0

    if args.command == "pre-commit":
        return handle_pre_commit(repo_root, strict=args.strict)
    if args.command == "check":
        return handle_check(
            repo_root,
            args.files,
            strict=args.strict,
            as_json=args.json,
            require_i18n=args.require_i18n,
        )
    if args.command == "replay-commit":
        return handle_replay_commit(repo_root, args.sha, as_json=args.json)
    if args.command == "audit-locales":
        return handle_audit_locales(repo_root, ref=args.ref, as_json=args.json)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
