"""Locate credential values embedded in structurally valid URL components."""

import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

from codex_filter.recognition.placeholders import is_explicit_placeholder

_SCHEME = re.compile(
    r"(?<![A-Za-z0-9+.-])(?P<scheme>[A-Za-z][A-Za-z0-9+.-]{1,31})://"
)
_URL_TERMINATORS = frozenset(" \t\r\n\"'`")
_TRAILING_PUNCTUATION = frozenset(".,;!)]}")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NAME_PART = re.compile(r"[A-Za-z0-9]+")
_DIRECT_CREDENTIAL_WORDS = frozenset(
    {"auth", "authorization", "credential", "passwd", "password", "secret"}
)
_KEY_PREFIXES = frozenset({"access", "api", "client", "private", "refresh", "signing"})
_METADATA_WORDS = frozenset(
    {"count", "example", "hint", "label", "length", "name", "sample", "status"}
)


@dataclass(frozen=True, slots=True)
class CredentialUrlSpan:
    """One credential value span in the original text, never the value itself."""

    start: int
    end: int
    component: str
    field_name: str | None = None
    is_placeholder: bool = False


def find_credential_url_spans(text: str) -> tuple[CredentialUrlSpan, ...]:
    """Find URL user-info passwords and credential-named query values."""

    return tuple(
        item
        for item in _all_credential_url_spans(text)
        if not item.is_placeholder
    )


def has_only_placeholder_credentials(text: str) -> bool:
    """Return true when every non-empty credential URL value is a placeholder."""

    values = _all_credential_url_spans(text)
    return bool(values) and all(item.is_placeholder for item in values)


def _all_credential_url_spans(text: str) -> tuple[CredentialUrlSpan, ...]:
    findings: list[CredentialUrlSpan] = []
    for match in _SCHEME.finditer(text):
        url_start = match.start()
        url_end = _url_end(text, match.end())
        if url_end <= match.end():
            continue
        findings.extend(_inspect_url(text, url_start, match.end(), url_end))
    return tuple(findings)


def _url_end(text: str, start: int) -> int:
    end = start
    while end < len(text):
        if text[end] in _URL_TERMINATORS or text[end] == ">":
            break
        if text[end] == "<":
            closing = text.find(">", end + 1)
            if closing < 0 or not is_explicit_placeholder(text[end : closing + 1]):
                break
            end = closing + 1
            continue
        end += 1
    while end > start and text[end - 1] in _TRAILING_PUNCTUATION:
        end -= 1
    return end


def _inspect_url(
    text: str, url_start: int, authority_start: int, url_end: int
) -> list[CredentialUrlSpan]:
    findings: list[CredentialUrlSpan] = []
    authority_end = _first_index(text, authority_start, url_end, "/?#")
    authority = text[authority_start:authority_end]
    at_offset = authority.rfind("@")
    if at_offset >= 0:
        userinfo_start = authority_start
        userinfo_end = authority_start + at_offset
        colon = text.find(":", userinfo_start, userinfo_end)
        if colon >= 0:
            _append_value(
                findings,
                text,
                colon + 1,
                userinfo_end,
                component="userinfo_password",
            )

    query_marker = text.find("?", authority_end, url_end)
    if query_marker < 0:
        return findings
    query_end = text.find("#", query_marker + 1, url_end)
    if query_end < 0:
        query_end = url_end

    field_start = query_marker + 1
    while field_start <= query_end:
        field_end = text.find("&", field_start, query_end)
        if field_end < 0:
            field_end = query_end
        equals = text.find("=", field_start, field_end)
        if equals >= 0:
            raw_name = text[field_start:equals]
            name = unquote_plus(raw_name)
            if _names_a_credential(name):
                _append_value(
                    findings,
                    text,
                    equals + 1,
                    field_end,
                    component="query_parameter",
                    field_name=name,
                )
        if field_end == query_end:
            break
        field_start = field_end + 1

    return findings


def _first_index(text: str, start: int, end: int, characters: str) -> int:
    indexes = [text.find(character, start, end) for character in characters]
    present = [index for index in indexes if index >= 0]
    return min(present, default=end)


def _append_value(
    findings: list[CredentialUrlSpan],
    text: str,
    start: int,
    end: int,
    *,
    component: str,
    field_name: str | None = None,
) -> None:
    if start >= end:
        return
    placeholder = is_explicit_placeholder(unquote_plus(text[start:end]))
    findings.append(
        CredentialUrlSpan(start, end, component, field_name, placeholder)
    )


def _names_a_credential(name: str) -> bool:
    separated = _CAMEL_BOUNDARY.sub("_", name)
    words = [part.casefold() for part in _NAME_PART.findall(separated)]
    if not words or any(word in _METADATA_WORDS for word in words):
        return False
    if any(word in _DIRECT_CREDENTIAL_WORDS for word in words) or "token" in words:
        return True
    return "key" in words and any(prefix in words for prefix in _KEY_PREFIXES)
