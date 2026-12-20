from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

_MITRE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_YARA_RULE_DECL_RE = re.compile(r"^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_TOP_LEVEL_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:(.*)$")
_YAML_KEY_LINE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_./|-]*)\s*:(.*)$")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")

MAX_RULE_CONTENT_CHARS = 32_000

FORMAT_EXTENSIONS: dict[str, str] = {
    "yara": "yar",
    "sigma": "yml",
    "snort": "rules",
    "suricata": "rules",
    "kql_hunt": "kql",
}

ALLOWED_EXPORT_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "yara": ("yar", "yara"),
    "sigma": ("yml", "yaml"),
    "snort": ("rules",),
    "suricata": ("rules",),
    "kql_hunt": ("kql",),
}

ValidationSeverity = Literal["error", "warning"]
ValidationStatus = Literal["valid", "valid_with_warnings", "invalid"]

_LIMITATION_NOTE = (
    "Conservative offline static structural validation only (pure Python, no external YARA/Sigma "
    "compiler or PyYAML library installed in the locked environment). Rules are never executed."
)


@dataclass(frozen=True)
class ValidationDiagnostic:
    severity: ValidationSeverity
    code: str
    message: str
    suggestion: str
    line: int | None = None
    column: int | None = None


@dataclass(frozen=True)
class ValidationReport:
    rule_format: str
    status: ValidationStatus
    diagnostics: list[ValidationDiagnostic]
    parser_mode: str = "offline_structural_static"
    limitation_note: str = _LIMITATION_NOTE


def sanitize_export_filename(rule_code: str, ext: str) -> str:
    """Return a path-traversal-safe export filename containing only safe ASCII characters."""
    cleaned_ext = ext.lower().lstrip(".").strip()
    if not cleaned_ext or not cleaned_ext.isalnum():
        cleaned_ext = "txt"
    base = rule_code.replace("\\", "/").split("/")[-1]
    base = base.replace("..", "-")
    safe_base = _SAFE_NAME_RE.sub("-", base).strip(".-") or "rule"
    return f"{safe_base[:64]}.{cleaned_ext}"


def _compute_status(diagnostics: list[ValidationDiagnostic]) -> ValidationStatus:
    if any(d.severity == "error" for d in diagnostics):
        return "invalid"
    if diagnostics:
        return "valid_with_warnings"
    return "valid"


def _validate_yara_structural(rule_content: str) -> list[ValidationDiagnostic]:
    diags: list[ValidationDiagnostic] = []
    if not rule_content or not rule_content.strip():
        diags.append(
            ValidationDiagnostic(
                severity="error",
                code="yara.empty_rule",
                message="YARA rule content is empty.",
                suggestion="Provide a rule declaration with a condition section.",
                line=1,
                column=1,
            )
        )
        return diags

    if len(rule_content) > MAX_RULE_CONTENT_CHARS:
        diags.append(
            ValidationDiagnostic(
                severity="error",
                code="yara.oversized",
                message=f"YARA rule exceeds the {MAX_RULE_CONTENT_CHARS}-character limit.",
                suggestion="Trim unused strings or split into smaller modular rules.",
            )
        )
        return diags

    lines = rule_content.splitlines()
    found_decl = False
    found_condition = False
    condition_line: int | None = None
    found_strings = False
    found_meta = False

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if _YARA_RULE_DECL_RE.match(line):
            found_decl = True
        if re.search(r"\bmeta\s*:", line, flags=re.IGNORECASE):
            found_meta = True
        if re.search(r"\bstrings\s*:", line, flags=re.IGNORECASE):
            found_strings = True
        cond_m = re.search(r"\bcondition\s*:(.*)$", line, flags=re.IGNORECASE)
        if cond_m:
            found_condition = True
            condition_line = idx
            rest = cond_m.group(1).strip().rstrip("}").strip()
            if not rest:
                # Check if subsequent non-blank, non-closing line provides condition body
                has_body = False
                for nxt in lines[idx:]:
                    ns = nxt.strip()
                    if not ns or ns.startswith("//"):
                        continue
                    if ns.startswith("}"):
                        break
                    has_body = True
                    break
                if not has_body:
                    diags.append(
                        ValidationDiagnostic(
                            severity="error",
                            code="yara.empty_condition",
                            message="YARA 'condition:' section appears empty.",
                            suggestion="Add a boolean expression such as 'any of them' or 'true'.",
                            line=idx,
                            column=1,
                        )
                    )
        if stripped.startswith("rule ") and not _YARA_RULE_DECL_RE.match(line):
            diags.append(
                ValidationDiagnostic(
                    severity="error",
                    code="yara.invalid_declaration",
                    message="Malformed YARA rule declaration.",
                    suggestion="Use 'rule <identifier> { ... }' (letters, digits, underscore).",
                    line=idx,
                    column=1,
                )
            )

    if not found_decl:
        diags.append(
            ValidationDiagnostic(
                severity="error",
                code="yara.missing_declaration",
                message="YARA rule is missing a valid 'rule <name>' declaration.",
                suggestion="Start with 'rule example_rule { condition: true }'.",
                line=1,
                column=1,
            )
        )

    # Scan delimiters ignoring comments and string literals
    brace_depth = 0
    paren_depth = 0
    in_block_comment = False
    in_string = False
    string_start: tuple[int, int] | None = None
    open_braces: list[tuple[int, int]] = []
    open_parens: list[tuple[int, int]] = []

    for ln_idx, line in enumerate(lines, start=1):
        i = 0
        in_line_comment = False
        while i < len(line):
            ch = line[i]
            nxt = line[i + 1] if i + 1 < len(line) else ""
            if in_block_comment:
                if ch == "*" and nxt == "/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue
            if in_line_comment:
                break
            if in_string:
                if ch == "\\" and i + 1 < len(line):
                    i += 2
                    continue
                if ch == '"':
                    in_string = False
                    string_start = None
                i += 1
                continue
            if ch == "/" and nxt == "/":
                in_line_comment = True
                break
            if ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
                continue
            if ch == '"':
                in_string = True
                string_start = (ln_idx, i + 1)
            elif ch == "{":
                brace_depth += 1
                open_braces.append((ln_idx, i + 1))
            elif ch == "}":
                brace_depth -= 1
                if brace_depth < 0:
                    diags.append(
                        ValidationDiagnostic(
                            severity="error",
                            code="yara.unbalanced_brace",
                            message="Unexpected closing '}' without matching '{'.",
                            suggestion="Remove the extra '}' or add the opening '{'.",
                            line=ln_idx,
                            column=i + 1,
                        )
                    )
                    brace_depth = 0
                elif open_braces:
                    open_braces.pop()
            elif ch == "(":
                paren_depth += 1
                open_parens.append((ln_idx, i + 1))
            elif ch == ")":
                paren_depth -= 1
                if paren_depth < 0:
                    diags.append(
                        ValidationDiagnostic(
                            severity="error",
                            code="yara.unbalanced_paren",
                            message="Unexpected closing ')' without matching '('.",
                            suggestion="Check parentheses inside the condition expression.",
                            line=ln_idx,
                            column=i + 1,
                        )
                    )
                    paren_depth = 0
                elif open_parens:
                    open_parens.pop()
            i += 1

    if in_string and string_start is not None:
        diags.append(
            ValidationDiagnostic(
                severity="error",
                code="yara.unclosed_string",
                message="Unclosed double-quoted string literal.",
                suggestion="Close the quote '\"' or escape internal quotes.",
                line=string_start[0],
                column=string_start[1],
            )
        )
    if in_block_comment:
        diags.append(
            ValidationDiagnostic(
                severity="error",
                code="yara.unclosed_comment",
                message="Unclosed block comment '/*'.",
                suggestion="Add a matching '*/' terminator.",
            )
        )
    if open_braces:
        ln, col = open_braces[-1]
        diags.append(
            ValidationDiagnostic(
                severity="error",
                code="yara.unbalanced_brace",
                message="Opening '{' is missing a matching closing '}'.",
                suggestion="Close the YARA rule block with '}'.",
                line=ln,
                column=col,
            )
        )
    if open_parens:
        ln, col = open_parens[-1]
        diags.append(
            ValidationDiagnostic(
                severity="error",
                code="yara.unbalanced_paren",
                message="Opening '(' is missing a matching closing ')'.",
                suggestion="Balance parentheses inside the condition expression.",
                line=ln,
                column=col,
            )
        )

    if not found_condition:
        diags.append(
            ValidationDiagnostic(
                severity="error",
                code="yara.missing_condition",
                message="YARA rule is missing a required 'condition:' section.",
                suggestion="Add 'condition:' followed by a boolean expression in the rule block.",
                line=condition_line or 1,
                column=1,
            )
        )

    if not found_meta:
        diags.append(
            ValidationDiagnostic(
                severity="warning",
                code="yara.missing_meta",
                message="Recommended 'meta:' section not found.",
                suggestion="Include description, author, reference, and date metadata.",
            )
        )
    if not found_strings:
        diags.append(
            ValidationDiagnostic(
                severity="warning",
                code="yara.missing_strings",
                message="No 'strings:' section found.",
                suggestion="Add string/hex patterns if this rule is not metadata-only.",
            )
        )
    return diags


def _has_unclosed_quote(value: str) -> bool:
    for quote in ('"', "'"):
        count = 0
        escaped = False
        for ch in value:
            if escaped:
                escaped = False
                continue
            if ch == "\\" and quote == '"':
                escaped = True
                continue
            if ch == quote:
                count += 1
        if count % 2 == 1:
            return True
    return False


def _validate_sigma_structural(rule_content: str) -> list[ValidationDiagnostic]:
    diags: list[ValidationDiagnostic] = []
    if not rule_content or not rule_content.strip():
        diags.append(
            ValidationDiagnostic(
                severity="error",
                code="sigma.empty_rule",
                message="Sigma rule content is empty.",
                suggestion="Provide YAML fields including title, logsource, and detection.",
                line=1,
                column=1,
            )
        )
        return diags

    if len(rule_content) > MAX_RULE_CONTENT_CHARS:
        diags.append(
            ValidationDiagnostic(
                severity="error",
                code="sigma.oversized",
                message=f"Sigma rule exceeds the {MAX_RULE_CONTENT_CHARS}-character limit.",
                suggestion="Trim verbose descriptions or split into focused Sigma rules.",
            )
        )
        return diags

    lines = rule_content.splitlines()
    top_keys: dict[str, int] = {}
    current_top: str | None = None
    has_condition = False
    condition_non_empty = False
    condition_line: int | None = None
    detection_children: list[str] = []
    logsource_children = 0

    for idx, line in enumerate(lines, start=1):
        if not line.strip() or line.lstrip().startswith("#") or line.strip() in ("---", "..."):
            continue
        if "\t" in line[: len(line) - len(line.lstrip())]:
            diags.append(
                ValidationDiagnostic(
                    severity="error",
                    code="sigma.tab_indentation",
                    message="Tab character used for YAML indentation.",
                    suggestion="Replace leading tabs with 2 spaces.",
                    line=idx,
                    column=line.index("\t") + 1,
                )
            )
            continue

        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()

        if indent == 0:
            m = _TOP_LEVEL_KEY_RE.match(line)
            if not m:
                diags.append(
                    ValidationDiagnostic(
                        severity="error",
                        code="sigma.invalid_yaml_line",
                        message="Top-level YAML line must use 'key: value' mapping syntax.",
                        suggestion="Fix syntax or indentation near this line.",
                        line=idx,
                        column=1,
                    )
                )
                continue
            key = m.group(1).lower()
            val = m.group(2).strip()
            if key in top_keys:
                diags.append(
                    ValidationDiagnostic(
                        severity="error",
                        code="sigma.duplicate_key",
                        message=f"Duplicate top-level YAML key '{key}'.",
                        suggestion="Keep each top-level Sigma field unique.",
                        line=idx,
                        column=1,
                    )
                )
            top_keys[key] = idx
            current_top = key
            if val and _has_unclosed_quote(val):
                diags.append(
                    ValidationDiagnostic(
                        severity="error",
                        code="sigma.unclosed_quote",
                        message=f"Unclosed quote in value for '{key}'.",
                        suggestion="Add the matching closing quote.",
                        line=idx,
                        column=line.find(":") + 2,
                    )
                )
        else:
            if stripped.startswith("-"):
                item_val = stripped[1:].strip()
                if item_val and _has_unclosed_quote(item_val):
                    diags.append(
                        ValidationDiagnostic(
                            severity="error",
                            code="sigma.unclosed_quote",
                            message="Unclosed quote in YAML list item.",
                            suggestion="Add the matching closing quote.",
                            line=idx,
                            column=indent + 1,
                        )
                    )
                continue
            km = _YAML_KEY_LINE_RE.match(line)
            if not km:
                diags.append(
                    ValidationDiagnostic(
                        severity="error",
                        code="sigma.invalid_yaml_line",
                        message="Malformed nested YAML entry (expected 'key: value' or '- item').",
                        suggestion="Verify colon spacing and indentation.",
                        line=idx,
                        column=indent + 1,
                    )
                )
                continue
            sub_key = km.group(1).lower()
            sub_val = km.group(2).strip()
            if sub_val and _has_unclosed_quote(sub_val):
                diags.append(
                    ValidationDiagnostic(
                        severity="error",
                        code="sigma.unclosed_quote",
                        message=f"Unclosed quote in value for '{sub_key}'.",
                        suggestion="Add the matching closing quote.",
                        line=idx,
                        column=line.find(":") + 2,
                    )
                )
            if current_top == "logsource":
                logsource_children += 1
            elif current_top == "detection":
                if indent == 2 and sub_key == "condition":
                    has_condition = True
                    condition_line = idx
                    condition_non_empty = bool(sub_val)
                    if not condition_non_empty:
                        diags.append(
                            ValidationDiagnostic(
                                severity="error",
                                code="sigma.empty_condition",
                                message="Sigma 'detection.condition' cannot be empty.",
                                suggestion=(
                                    "Set a condition such as 'selection' or "
                                    "'selection and not filter'."
                                ),
                                line=idx,
                                column=indent + 1,
                            )
                        )
                elif indent == 2:
                    detection_children.append(sub_key)

    if "title" not in top_keys:
        diags.append(
            ValidationDiagnostic(
                severity="error",
                code="sigma.missing_title",
                message="Sigma rule is missing required 'title:' field.",
                suggestion="Add a concise title describing the detection behavior.",
                line=1,
                column=1,
            )
        )
    if "logsource" not in top_keys:
        diags.append(
            ValidationDiagnostic(
                severity="error",
                code="sigma.missing_logsource",
                message="Sigma rule is missing required 'logsource:' section.",
                suggestion="Specify category, product, or service under 'logsource:'.",
                line=1,
                column=1,
            )
        )
    elif logsource_children == 0:
        diags.append(
            ValidationDiagnostic(
                severity="warning",
                code="sigma.empty_logsource",
                message="Sigma 'logsource:' section has no nested fields.",
                suggestion="Add product/category/service (e.g., product: windows).",
                line=top_keys["logsource"],
                column=1,
            )
        )
    if "detection" not in top_keys:
        diags.append(
            ValidationDiagnostic(
                severity="error",
                code="sigma.missing_detection",
                message="Sigma rule is missing required 'detection:' section.",
                suggestion="Add at least one selection block and a 'condition:' entry.",
                line=1,
                column=1,
            )
        )
    else:
        if not has_condition:
            diags.append(
                ValidationDiagnostic(
                    severity="error",
                    code="sigma.missing_condition",
                    message="Sigma 'detection:' section is missing required 'condition:'.",
                    suggestion="Add '  condition: selection' under 'detection:'.",
                    line=condition_line or top_keys["detection"],
                    column=1,
                )
            )
        if not detection_children:
            diags.append(
                ValidationDiagnostic(
                    severity="warning",
                    code="sigma.missing_selection",
                    message="Sigma 'detection:' section has no selection/filter blocks.",
                    suggestion="Define a selection mapping such as '  selection:'.",
                    line=top_keys["detection"],
                    column=1,
                )
            )

    if "id" not in top_keys:
        diags.append(
            ValidationDiagnostic(
                severity="warning",
                code="sigma.missing_id",
                message="Recommended Sigma UUID 'id:' field not found.",
                suggestion="Add a stable UUID to support downstream SIEM correlation.",
            )
        )
    if "level" not in top_keys:
        diags.append(
            ValidationDiagnostic(
                severity="warning",
                code="sigma.missing_level",
                message="Recommended Sigma 'level:' field not found.",
                suggestion="Add level: low | medium | high | critical.",
            )
        )
    return diags


def validate_rule_report(rule_format: str, rule_content: str) -> ValidationReport:
    """Run conservative offline structural validation returning structured diagnostics."""
    if rule_format == "yara":
        diags = _validate_yara_structural(rule_content)
    elif rule_format == "sigma":
        diags = _validate_sigma_structural(rule_content)
    elif rule_format in ("snort", "suricata"):
        diags = []
        lower = rule_content.strip().lower()
        if not lower:
            diags.append(
                ValidationDiagnostic(
                    severity="error",
                    code="ids.empty_rule",
                    message=f"{rule_format} rule content is empty.",
                    suggestion="Provide a valid alert/drop rule.",
                    line=1,
                    column=1,
                )
            )
        else:
            if not lower.startswith(("alert ", "drop ", "reject ", "pass ", "#")):
                diags.append(
                    ValidationDiagnostic(
                        severity="warning",
                        code="ids.action_prefix",
                        message=f"{rule_format} rule normally starts with 'alert '.",
                        suggestion="Start with alert, drop, reject, or pass.",
                        line=1,
                        column=1,
                    )
                )
            if "(" not in rule_content or ")" not in rule_content:
                diags.append(
                    ValidationDiagnostic(
                        severity="warning",
                        code="ids.missing_options",
                        message=f"{rule_format} rule should contain rule options '(...)'.",
                        suggestion="Add rule options such as (msg:'...'; sid:1000001;).",
                    )
                )
    elif rule_format == "kql_hunt":
        diags = []
        lower = rule_content.strip().lower()
        if not lower:
            diags.append(
                ValidationDiagnostic(
                    severity="error",
                    code="kql.empty_query",
                    message="KQL hunt query is empty.",
                    suggestion="Provide a table name and filter expression.",
                    line=1,
                    column=1,
                )
            )
        elif "|" not in rule_content and "where" not in lower:
            diags.append(
                ValidationDiagnostic(
                    severity="warning",
                    code="kql.missing_filter",
                    message="KQL hunt query normally includes '|' or 'where' operators.",
                    suggestion="Narrow results with '| where ...' to avoid full-table scans.",
                )
            )
    else:
        diags = [
            ValidationDiagnostic(
                severity="error",
                code="rule.unsupported_format",
                message=f"Unsupported rule format '{rule_format}'.",
                suggestion="Use one of yara, sigma, snort, suricata, or kql_hunt.",
            )
        ]

    return ValidationReport(
        rule_format=rule_format,
        status=_compute_status(diags),
        diagnostics=diags,
    )


def validate_rule_syntax_static(rule_format: str, rule_content: str) -> list[str]:
    """Backward-compatible list of plain diagnostic messages."""
    report = validate_rule_report(rule_format, rule_content)
    return [d.message for d in report.diagnostics]


def normalize_mitre_ids(raw_ids: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in raw_ids:
        tid = raw.strip().upper()
        if not tid:
            continue
        if not _MITRE_RE.match(tid):
            raise ValueError(
                f"Invalid MITRE ATT&CK technique ID '{raw}' (expected TXXXX or TXXXX.XXX)."
            )
        if tid not in seen:
            seen.add(tid)
            out.append(tid)
    return out
