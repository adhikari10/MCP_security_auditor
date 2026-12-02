"""
Turns a markdown document into chunks for the knowledge base.

Why chunk by heading: a heading is the author telling us where one idea
ends and the next begins, so a section is usually a complete thought.
That gives better search results than cutting every N characters.

Two fixes on top of that:
  - Tiny sections (one or two sentences) carry too little meaning to
    search well, so they are merged with their neighbours.
  - Very long sections are split, because all-MiniLM-L6-v2 only reads
    about 256 tokens (roughly 1000 characters of English). Anything
    after that is silently ignored by the model. The section name is
    embedded together with the content, so it counts towards the limit.

Everything here is a pure function. No database, no model, no network.
The text being chunked is untrusted data and is only ever cut and copied.
"""

import re
from dataclasses import dataclass

ALLOWED_CATEGORIES = ("tool_poisoning", "excessive_agency", "secrets_exposure", "general")

# Sizes are in characters.
# MIN_CHARS applies to a chunk's content.
# MAX_CHARS applies to what is actually embedded, which is the section
# name plus the content (see embedding_text). It is tied to the model's
# 256 token limit. 1000 is a cautious estimate (about 4 characters per
# token), not a measured value. Check it with the real tokenizer.
MIN_CHARS = 300
MAX_CHARS = 1000

# Room kept free for a " (part 12/12)" suffix when a section is split.
_PART_SUFFIX_ROOM = len(" (part 99/99)")
# A split piece is never forced below this, even under a very long heading.
_MIN_SPLIT_BUDGET = 200

_HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_FENCE = re.compile(r"^\s*(```|~~~)")
# A line that is only an MDX/JSX tag, like <Note> or </Note> or <Frame>.
_JSX_TAG_LINE = re.compile(r"^\s*</?[A-Z][A-Za-z0-9]*(\s[^>]*)?/?>\s*$")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")


@dataclass(frozen=True)
class Chunk:
    source_url: str
    section: str
    category: str
    owasp_id: str | None
    content: str

    def __post_init__(self):
        validate_category(self.category)
        if not self.source_url:
            raise ValueError("Chunk needs a source_url")
        if not self.section.strip():
            raise ValueError("Chunk needs a section name")
        if not self.content.strip():
            raise ValueError(f"Chunk '{self.section}' has no content")


@dataclass(frozen=True)
class SectionRule:
    """Gives one part of a document its own category.

    `match` is compared to heading titles (case does not matter, the
    whole title must match). The rule applies to that heading and
    everything under it.
    """

    match: str
    category: str
    owasp_id: str | None = None

    def __post_init__(self):
        validate_category(self.category)
        if not self.match.strip():
            raise ValueError("SectionRule needs a non-empty match")


@dataclass(frozen=True)
class _Section:
    path: tuple[str, ...]  # heading titles from the top down to this one
    body: str


def validate_category(category: str) -> str:
    """Fail loudly on a category the database would reject anyway."""
    if category not in ALLOWED_CATEGORIES:
        raise ValueError(f"Unknown category '{category}'. Allowed: {', '.join(ALLOWED_CATEGORIES)}")
    return category


def embedding_text(chunk: Chunk) -> str:
    """The text that gets embedded for a chunk.

    The section name goes in front because a chunk like "Use allowlists"
    means little without knowing it sits under "Prompt Injection >
    Prevention". This matches the keyword index, which also covers
    section plus content.
    """
    return f"{chunk.section}\n{chunk.content}"


def clean_markdown(text: str) -> str:
    """Remove parts that are noise for search: front matter, diagrams, MDX tags."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")

    # YAML front matter: a block between two '---' lines at the very top.
    if lines and lines[0].strip() == "---":
        for i in range(1, len(lines)):
            if lines[i].strip() == "---":
                lines = lines[i + 1:]
                break

    out = []
    in_fence = False
    drop_fence = False
    for line in lines:
        if _FENCE.match(line):
            if not in_fence:
                in_fence = True
                # Mermaid diagrams are drawing commands, not readable text.
                drop_fence = line.strip().lstrip("`~").strip().lower().startswith("mermaid")
                if not drop_fence:
                    out.append(line)
            else:
                in_fence = False
                if not drop_fence:
                    out.append(line)
                drop_fence = False
            continue
        if in_fence:
            if not drop_fence:
                out.append(line)
            continue
        if _JSX_TAG_LINE.match(line):
            continue
        out.append(line)
    return "\n".join(out)


def split_sections(text: str) -> list[_Section]:
    """Cut markdown into sections, one per heading, keeping the heading path.

    Lines starting with '#' inside a code block are shell comments, not
    headings, so code blocks are tracked and left alone.
    """
    sections: list[_Section] = []
    stack: list[tuple[int, str]] = []  # (level, title) of the open headings
    body: list[str] = []
    in_fence = False

    def flush():
        text_body = "\n".join(body).strip()
        if text_body:
            path = tuple(title for _, title in stack) or ("Introduction",)
            sections.append(_Section(path, text_body))
        body.clear()

    for line in text.split("\n"):
        if _FENCE.match(line):
            in_fence = not in_fence
            body.append(line)
            continue
        match = None if in_fence else _HEADING.match(line)
        if match:
            flush()
            level = len(match.group(1))
            while stack and stack[-1][0] >= level:
                stack.pop()
            stack.append((level, match.group(2).strip()))
        else:
            body.append(line)
    flush()
    return sections


def _tag_for(path: tuple[str, ...], default: tuple[str, str | None], rules: list[SectionRule]) -> tuple[str, str | None]:
    """Pick category and owasp_id for a section. The deepest matching heading wins."""
    for title in reversed(path):
        for rule in rules:
            if rule.match.strip().lower() == title.strip().lower():
                return rule.category, rule.owasp_id
    return default


def _is_skipped(path: tuple[str, ...], skip_sections: list[str]) -> bool:
    wanted = {s.strip().lower() for s in skip_sections}
    return any(title.strip().lower() in wanted for title in path)


def _common_prefix(a: tuple[str, ...], b: tuple[str, ...]) -> tuple[str, ...]:
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return a[:n]


@dataclass
class _Block:
    """One or more sections on their way to becoming a chunk."""

    path: tuple[str, ...]
    tag: tuple[str, str | None]
    parts: list[tuple[tuple[str, ...], str]]

    def text(self) -> str:
        if len(self.parts) == 1:
            return self.parts[0][1]
        # When sections are merged, keep each sub heading as a line of
        # text so the reader (and the search) can still see the structure.
        pieces = []
        for path, body in self.parts:
            extra = path[len(self.path):]
            pieces.append(f"{' > '.join(extra)}\n{body}" if extra else body)
        return "\n\n".join(pieces)

    def size(self) -> int:
        return len(self.text())

    def name(self) -> str:
        # Named after its first section, so two merged chunks under the
        # same parent heading still get different names.
        name = " > ".join(self.parts[0][0])
        more = len(self.parts) - 1
        return f"{name} (and {more} more)" if more else name

    def embed_size(self) -> int:
        # Same shape as embedding_text(): name, newline, content.
        return len(self.name()) + 1 + self.size()


def _can_merge(first: _Block, second: _Block, max_chars: int) -> bool:
    """Merge only close relatives: siblings, or a parent with its child."""
    if first.tag != second.tag:
        return False
    shared = _common_prefix(first.path, second.path)
    # They must share everything except possibly their own last heading.
    if len(shared) < 1 or len(shared) < len(first.path) - 1:
        return False
    if len(shared) < len(second.path) - 1 and shared != first.path:
        return False
    merged = _Block(shared, first.tag, first.parts + second.parts)
    return merged.embed_size() <= max_chars


def _merge(first: _Block, second: _Block) -> _Block:
    return _Block(_common_prefix(first.path, second.path), first.tag, first.parts + second.parts)


def _merge_small(blocks: list[_Block], min_chars: int, max_chars: int) -> list[_Block]:
    out: list[_Block] = []
    i = 0
    while i < len(blocks):
        current = blocks[i]
        i += 1
        # Pull in following sections while this one is still too small.
        while current.size() < min_chars and i < len(blocks) and _can_merge(current, blocks[i], max_chars):
            current = _merge(current, blocks[i])
            i += 1
        # Still too small and nothing ahead fits: try the one before.
        if current.size() < min_chars and out and _can_merge(out[-1], current, max_chars):
            out[-1] = _merge(out[-1], current)
        else:
            out.append(current)
    return out


def split_long_text(text: str, max_chars: int = MAX_CHARS) -> list[str]:
    """Split text into pieces of at most max_chars.

    Tries the gentlest cut first: between paragraphs, then between
    sentences, and only as a last resort between words.
    """
    if max_chars < 1:
        raise ValueError("max_chars must be at least 1")
    if len(text) <= max_chars:
        return [text]

    units: list[str] = []
    for para in re.split(r"\n\s*\n", text):
        para = para.strip()
        if not para:
            continue
        if len(para) <= max_chars:
            units.append(para)
            continue
        for sentence in _SENTENCE_END.split(para):
            sentence = sentence.strip()
            while len(sentence) > max_chars:
                cut = sentence.rfind(" ", 0, max_chars + 1)
                if cut <= 0:
                    cut = max_chars
                units.append(sentence[:cut].strip())
                sentence = sentence[cut:].strip()
            if sentence:
                units.append(sentence)

    # Aim for pieces of similar size instead of filling each one to the
    # limit, which tends to leave a tiny leftover at the end.
    total = sum(len(u) for u in units)
    target = total / max(1, -(-total // max_chars))

    pieces: list[str] = []
    current = ""
    for unit in units:
        candidate = f"{current}\n\n{unit}" if current else unit
        if len(candidate) <= max_chars and len(current) < target:
            current = candidate
        else:
            if current:
                pieces.append(current)
            current = unit
    if current:
        pieces.append(current)
    return pieces


def chunk_markdown(
    text: str,
    source_url: str,
    category: str,
    owasp_id: str | None = None,
    section_rules: list[SectionRule] | None = None,
    skip_sections: list[str] | None = None,
    min_chars: int = MIN_CHARS,
    max_chars: int = MAX_CHARS,
) -> list[Chunk]:
    """Chunk one markdown document.

    category and owasp_id are the document's defaults. section_rules can
    give single sections a different tag. skip_sections drops whole
    sections by heading title (for example link lists).
    """
    validate_category(category)
    if min_chars > max_chars:
        raise ValueError("min_chars cannot be larger than max_chars")
    rules = section_rules or []
    skip = skip_sections or []
    default = (category, owasp_id)

    blocks = [
        _Block(s.path, _tag_for(s.path, default, rules), [(s.path, s.body)])
        for s in split_sections(clean_markdown(text))
        if not _is_skipped(s.path, skip)
    ]
    blocks = _merge_small(blocks, min_chars, max_chars)

    chunks: list[Chunk] = []
    for block in blocks:
        section = block.name()
        # The limit covers section name plus content, because that is
        # what the model reads. Only a heading of several hundred
        # characters could push a piece past it.
        budget = max(_MIN_SPLIT_BUDGET, max_chars - len(section) - 1)
        if block.embed_size() > max_chars:
            budget = max(_MIN_SPLIT_BUDGET, budget - _PART_SUFFIX_ROOM)
        pieces = split_long_text(block.text(), budget)
        for n, piece in enumerate(pieces, start=1):
            name = section if len(pieces) == 1 else f"{section} (part {n}/{len(pieces)})"
            chunks.append(Chunk(source_url, name, block.tag[0], block.tag[1], piece))
    return chunks
