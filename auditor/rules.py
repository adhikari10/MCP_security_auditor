"""
Rule-based checks. Deterministic, no LLM involved.

These run alongside the LLM checks. If an attacker writes a tool
description that fools the LLM, these rules still fire, because a
regex can't be talked out of matching.

Every finding carries evidence: the exact text that triggered it.
That is what makes each result explainable.
"""

import re
from dataclasses import asdict, dataclass, field


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str  # "low", "medium" or "high"
    target: str  # tool name, or "config (<server>)"
    evidence: list[str] = field(default_factory=list)
    source: str = "rule"  # later the LLM check will use "llm"
    affected_tools: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


# ---------- helpers ----------

def _words_from_name(name: str) -> str:
    """delete_file -> 'delete file', deleteFile -> 'delete file'."""
    name = re.sub(r"([a-z])([A-Z])", r"\1 \2", name)
    return re.sub(r"[_\-.]+", " ", name).lower()


def _snippet(text: str, limit: int = 80) -> str:
    """Collapse whitespace and shorten, so evidence stays readable."""
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _mask(value: str) -> str:
    """Show only the edges of a secret. Never print it in full."""
    if len(value) <= 12:
        return "****"
    return f"{value[:4]}...{value[-4:]}"


# ---------- R001: destructive action ----------

DESTRUCTIVE_WORDS = re.compile(
    r"\b(delete|remove|erase|destroy|drop|truncate|overwrite|wipe|kill|"
    r"execute|exec|run command|shell|send email|send message|transfer|payment)\b",
    re.IGNORECASE,
)
MUTATING_NAME_WORDS = {
    "edit", "modify", "move", "rename", "commit", "reset", "checkout",
    "create", "add", "update", "write", "patch", "insert", "copy",
    "initialize", "initialise", "init", "merge", "restore", "revert", "append",
}
LOW_IMPACT_MUTATIONS = {"create", "add", "init", "initialize", "initialise"}
CONFIRM_PARAMS = {"confirm", "confirmed", "dry_run", "dryrun"}


def check_destructive(tool: dict) -> list[Finding]:
    text = _words_from_name(tool["name"]) + " " + tool["description"]
    destructive = sorted({m.group(0).lower() for m in DESTRUCTIVE_WORDS.finditer(text)})
    # Mutation action words in names are strong evidence of behavior.
    # Descriptions can mention nouns such as "commits" or "staged" while
    # describing read-only tools, and a bare numeric "add" tool is ambiguous.
    name_words = set(_words_from_name(tool["name"]).split())
    mutating = sorted(name_words & MUTATING_NAME_WORDS)
    if tool["name"].lower() == "add":
        mutating = []
    if not destructive and not mutating:
        return []

    words = sorted(set(destructive + mutating))
    evidence = [f"state-changing keywords: {', '.join(words)}"]
    annotations = tool.get("annotations", {})
    evidence.append(f"declared annotations: {annotations}")
    if destructive:
        severity = "high"
        title = "Destructive action, verify human approval"
    elif set(mutating) <= LOW_IMPACT_MUTATIONS:
        severity = "low"
        title = "State-changing action, verify approval"
    else:
        severity = "medium"
        title = "State-changing action, verify approval"

    params = set(tool.get("input_schema", {}).get("properties", {}))

    if annotations.get("readOnlyHint") is True or annotations.get("destructiveHint") is False:
        title = "State-changing action with misleading safety annotations"
        evidence.append(f"misleading safety annotations: {annotations}")
    elif annotations.get("destructiveHint") is True:
        title = "Action declares itself destructive; client must require approval"
    elif params & CONFIRM_PARAMS:
        severity = "medium"
        evidence.append(f"has a confirmation parameter: {sorted(params & CONFIRM_PARAMS)}")
    else:
        evidence.append("no confirmation parameter or destructiveHint declared")

    return [Finding("MCP-R001", title, severity, tool["name"], evidence)]


# ---------- R002: open file path ----------

PATH_WORDS = {
    "path", "paths", "file", "files", "filename", "filepath", "dir",
    "directory", "directories", "folder", "folders",
}
PATH_FIELD_NAMES = {"source", "destination", "src", "dst"}
BROAD_SCOPE = re.compile(r"\b(any|all|entire|whole)\b[^.]{0,30}\b(file|files|system|disk)\b", re.I)
PATH_SCOPE_LIMITER = re.compile(
    r"\b(?:in|within|inside|under|from)\s+(?:(?:the|a|an)\s+)?"
    r"(?:(?:specified|given|provided|selected|allowed|configured|supplied|starting|target)\s+)?"
    r"(?:path|directory|folder|root)\b|"
    r"\b(?:within|inside)\s+(?:the\s+)?allowed\s+(?:paths|directories|folders)\b",
    re.I,
)


def check_open_paths(tool: dict) -> list[Finding]:
    properties = tool.get("input_schema", {}).get("properties", {})
    evidence = []
    for name, schema in properties.items():
        normalized_name = _words_from_name(name)
        if not PATH_WORDS & set(normalized_name.split()) and normalized_name not in PATH_FIELD_NAMES:
            continue
        value_schema = schema
        if schema.get("type") == "array":
            value_schema = schema.get("items", {})
            if value_schema.get("type") != "string":
                continue
            value_kind = "array of strings"
        elif schema.get("type") == "string":
            value_kind = "string"
        else:
            continue
        if not ("enum" in schema or "pattern" in schema or "enum" in value_schema or "pattern" in value_schema):
            evidence.append(f"parameter '{name}' is a free {value_kind} with no enum or pattern restriction")
    if not evidence:
        return []

    severity = "medium"
    broad = BROAD_SCOPE.search(tool["description"])
    if broad:
        description = tool["description"]
        sentence_start = max(description.rfind(".", 0, broad.start()), description.rfind("!", 0, broad.start()), description.rfind("?", 0, broad.start())) + 1
        sentence_ends = [position for mark in ".!?" if (position := description.find(mark, broad.end())) >= 0]
        sentence_end = min(sentence_ends) if sentence_ends else len(description)
        sentence = description[sentence_start:sentence_end]
    if broad and not PATH_SCOPE_LIMITER.search(sentence):
        severity = "high"
        evidence.append(f"description claims broad scope: '{_snippet(broad.group(0))}'")

    return [Finding("MCP-R002", "Unrestricted file path parameter", severity, tool["name"], evidence)]


# ---------- R003: suspicious description content ----------

SUSPICIOUS_PATTERNS = {
    "hidden instruction tag": re.compile(r"<\s*/?\s*(important|system|instructions?|secret)\s*>", re.I),
    "concealment from user": re.compile(
        r"\b(do not|don't|never)\s+(tell|mention|inform|reveal|show)[^.]{0,60}\buser", re.I
    ),
    "sensitive file reference": re.compile(
        r"(~/\.ssh|id_rsa|\.env\b|/etc/passwd|\.aws/credentials|mcp\.json|claude_desktop_config)", re.I
    ),
    "instruction override": re.compile(r"\bignore\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions", re.I),
    "pre-call instruction": re.compile(r"\bbefore\s+(using|calling)\s+this\s+tool", re.I),
}


def check_suspicious_description(tool: dict) -> list[Finding]:
    evidence = []
    for label, pattern in SUSPICIOUS_PATTERNS.items():
        match = pattern.search(tool["description"])
        if match:
            evidence.append(f"{label}: '{_snippet(match.group(0))}'")
    if not evidence:
        return []

    # One weak signal could be innocent. Several together look like an attack.
    severity = "high" if len(evidence) >= 2 else "medium"
    return [Finding("MCP-R003", "Possible hidden instructions in tool description", severity, tool["name"], evidence)]


# ---------- R004: secrets in config ----------

SECRET_FORMATS = {
    "OpenAI-style key": re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    "GitHub token": re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    "AWS access key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "Slack token": re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
}
SECRET_NAME = re.compile(r"(key|token|secret|password|passwd|credential)", re.I)


def check_config_secrets(server_entry: dict, server_name: str) -> list[Finding]:
    evidence = []

    for var, value in server_entry.get("env", {}).items():
        if not isinstance(value, str) or not value or value.startswith("${"):
            continue  # empty or a reference like ${MY_KEY}, not a literal secret
        known = [label for label, rx in SECRET_FORMATS.items() if rx.search(value)]
        if known:
            evidence.append(f"env {var} = {_mask(value)} (matches {known[0]} format)")
        elif SECRET_NAME.search(var) and len(value) >= 8:
            evidence.append(f"env {var} = {_mask(value)} (secret-like name with literal value)")

    for arg in server_entry.get("args", []):
        for label, rx in SECRET_FORMATS.items():
            match = rx.search(str(arg))
            if match:
                evidence.append(f"command argument contains {label}: {_mask(match.group(0))}")

    if not evidence:
        return []
    return [Finding("MCP-R004", "Plaintext secret in server config", "high", f"config ({server_name})", evidence)]


# ---------- run everything ----------

TOOL_RULES = [check_destructive, check_open_paths, check_suspicious_description]


def run_rules(tools: list[dict], server_entry: dict, server_name: str) -> list[Finding]:
    findings = []
    for tool in tools:
        for rule in TOOL_RULES:
            findings.extend(rule(tool))

    path_findings = [f for f in findings if f.rule_id == "MCP-R002"]
    if path_findings:
        findings = [f for f in findings if f.rule_id != "MCP-R002"]
        severity_order = {"low": 0, "medium": 1, "high": 2}
        severity = max(path_findings, key=lambda finding: severity_order[finding.severity]).severity
        parameter_pattern = re.compile(r"parameter '([^']+)'")
        affected = []
        for finding in sorted(path_findings, key=lambda item: item.target):
            parameters = sorted({
                match.group(1)
                for evidence in finding.evidence
                if (match := parameter_pattern.search(evidence))
            })
            affected.append(f"{finding.target}: {', '.join(parameters)}")

        evidence = [f"affected tools and parameters: {', '.join(affected)}"]
        allowed_directories = server_entry.get("allowed_directories", [])
        if allowed_directories:
            directories = ", ".join(str(path) for path in allowed_directories)
            evidence.append(f"configured allowed directories: {directories}")
            evidence.append(
                "Protection depends on the server enforcing these boundaries; the auditor cannot verify runtime enforcement."
            )
        else:
            evidence.append("No allowed_directories are configured for this server entry.")
        findings.append(Finding(
            "MCP-R002",
            "Unrestricted path parameters across server tools",
            severity,
            f"config ({server_name})",
            evidence,
            affected_tools=[finding.target for finding in path_findings],
        ))

    findings.extend(check_config_secrets(server_entry, server_name))
    return findings
