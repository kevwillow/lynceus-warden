"""Shared redaction helpers for ntfy topic / URL surfaces.

The ntfy topic functions as a shared-secret URL path component on public
brokers: anyone who knows it can both subscribe to alerts and inject false
alerts. Any log line, terminal print, or rendered template that echoes the
raw topic leaks that secret. Centralizing the redaction shape here keeps
every leak surface consistent — the webui rendering, the notifier's failure
logs, and the setup wizard's summary / probe-error prints all defer to the
same helpers.

The format ``prefix•••suffix`` is borrowed verbatim from the existing
webui helper so operators see one recognizable shape across all surfaces.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import yaml
from pydantic import BaseModel, TypeAdapter, ValidationError


def redact_ntfy_topic(topic: str | None) -> str:
    """Return a length-preserving-ish redaction of an ntfy topic.

    Topics of 6+ characters render as first 4 + ``•••`` + last 2; shorter
    topics collapse to ``•••``; ``None`` and empty input return ``""``.
    Mirrors the original ``_redact_ntfy_topic`` from ``webui/app.py``.
    """
    if topic is None:
        return ""
    if len(topic) < 6:
        return "•••" if topic else ""
    return topic[:4] + "•••" + topic[-2:]


def url_without_password(url: str) -> str:
    """``url`` with any ``user:pass@`` left out. Works on text that is no valid URL."""
    try:
        parts = urlsplit(url)
        parts.port  # noqa: B018 -- raises where the host part is no host:port
    except ValueError:
        parts = None
    # "u:#w@h" splits into a host "u" with an empty port: not cleanly.
    if parts is not None and parts.netloc and not parts.netloc.endswith(":"):
        if "@" not in parts.netloc:
            return url
        return urlunsplit(parts._replace(netloc=parts.netloc.rpartition("@")[2]))
    # Up to the LAST "@", so a password holding "@", "/" or "#" goes whole.
    return re.sub(r"^\s*((?:[A-Za-z][A-Za-z0-9+.-]*:)?//)?.*@", r"\1", url)


def login_notes(
    stored: str, typed: str = "", *, box: str | None = None, ticked: bool = False
) -> dict[str, bool]:
    """What a form says about logins it does not show.

    ``typed`` is a refused entry and ``box`` what the box now holds; None means
    the stored address, as shown. ``ticked`` is the "remove" checkbox. "Leave
    the address as it is to keep it" is said only where doing that keeps it.
    """
    shown = url_without_password(stored)
    stored_login = shown != stored
    return {
        "stored_shown": shown,
        "login_note": stored_login and not ticked and box in (None, shown),
        "stored_login": stored_login,
        "remove_ticked": ticked,
        "retype_login": url_without_password(typed) != typed,
    }


#: Said when the form was filled in before the stored address changed.
ADDRESS_CHANGED = "The address has changed since this page was opened. Check it and submit again."


def form_is_old(shown_url: str | None, stored: str) -> bool:
    """True when a form's hidden field names an address no longer stored.

    None means the form carried no such field.
    """
    return shown_url is not None and shown_url != url_without_password(stored)


def submitted_url(typed: str, stored: str, *, remove_login: bool = False) -> str:
    """The address a form means, when its box was filled with ``stored`` shown
    without the login: submitted unchanged, the stored address stays.
    """
    if remove_login:
        return typed
    return stored if typed == url_without_password(stored) else typed


#: What to say about an address that :func:`at_sign_after_host` finds.
AT_SIGN_ADVICE = "has an @ after the host. In a name or password write / as %2F and @ as %40."


def address_problem(url: str) -> str | None:
    """Why ``url`` is refused without being shown, or None."""
    if any(c in url for c in "\t\r\n"):
        return "holds a tab or a line break."
    return AT_SIGN_ADVICE if at_sign_after_host(url) else None


def at_sign_after_host(url: str) -> bool:
    """True for an "@" past the host part, the sign of an unencoded password."""
    rest = url.partition("//")[2]
    host = re.split(r"[/?#\\]", rest, maxsplit=1)[0]
    return "@" in rest[len(host) :]


class HidesPassword(str):
    """A configured address holding a password, which printing leaves out.

    str(), repr(), f-strings, %-formatting and templates show it without the
    password. str methods (rstrip, replace) still give the real text, which is
    what the request and the config writer use.
    """

    def __str__(self) -> str:
        # Handed on as a plain str: url_without_password can return what it is
        # given, which would bring str() and repr() back here.
        return url_without_password(str.__str__(self))

    def __repr__(self) -> str:
        return repr(str(self))

    def __format__(self, spec: str) -> str:
        return format(str(self), spec)


def redact_topic_in_url(url: str | None) -> str:
    """Replace the final path segment of a URL with the redacted topic form.

    URLs with no path (``https://ntfy.sh``) or a bare-root path
    (``https://ntfy.sh/``) are returned unchanged — there is no topic to
    redact. Query strings and fragments are preserved. Trailing slashes
    on the topic segment are preserved. A ``user:pass@`` is left out. An input
    that ``urlsplit`` rejects still has its last segment masked, without
    raising, so this helper is safe to wrap around any log string.
    """
    if not url:
        return url or ""
    url = url_without_password(url)
    try:
        parts = urlsplit(url)
    except ValueError:
        head, sep, tail = url.rstrip("/").rpartition("/")
        return head + sep + redact_ntfy_topic(tail)
    path = parts.path
    if not path or path == "/":
        return url
    trailing_slash = path.endswith("/")
    stripped = path.rstrip("/")
    if not stripped:
        return url
    head, sep, tail = stripped.rpartition("/")
    if not tail:
        return url
    redacted_tail = redact_ntfy_topic(tail)
    new_path = (head + sep if sep else "") + redacted_tail + ("/" if trailing_slash else "")
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))


class _Loader(yaml.SafeLoader):
    """``SafeLoader``, giving a place for a value its own type cannot read."""

    def construct_object(self, node, deep=False):
        try:
            return super().construct_object(node, deep)
        except (ValueError, KeyError, AttributeError, TypeError) as exc:
            # A date that does not exist, or a tag such as !!int on other text.
            # Python's message can quote the text; a date's ValueError does not.
            kind = node.tag.rpartition(":")[2]
            why = f": {exc}" if kind == "timestamp" and isinstance(exc, ValueError) else ""
            raise yaml.constructor.ConstructorError(
                None, None, f"this value is not a valid {kind}{why}", node.start_mark
            ) from None


def load_yaml(source: object) -> object:
    """``yaml.safe_load``, with errors that quote nothing from the file.

    PyYAML's messages show the line in question, or a name taken from it, and
    that line may hold an address with a password. The line and column and the
    kind of problem are kept, and so is the exception's class.
    """
    try:
        return yaml.load(source, Loader=_Loader)  # noqa: S506 -- a SafeLoader
    except yaml.MarkedYAMLError as exc:
        raise type(exc)(
            _unquoted(exc.context),
            _unmarked(exc.context_mark),
            _unquoted(exc.problem),
            _unmarked(exc.problem_mark),
            _unquoted(exc.note),
        ) from None


#: One quoted part, escaped quotes and all, and those that hold nothing of the file's own.
_QUOTED_RE = re.compile(r"""'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*\"""")
_NO_WORD_RE = re.compile(r"'(\\t|<[a-z ]+>|[^A-Za-z0-9\\]?)'")


def _unquoted(text: str | None) -> str | None:
    """Keep one quoted sign, a tab and "<stream end>"; drop everything else in quotes."""
    if text is None:
        return None
    return _QUOTED_RE.sub(lambda m: m[0] if _NO_WORD_RE.fullmatch(m[0]) else "'...'", text)


def _unmarked(mark: yaml.Mark | None) -> yaml.Mark | None:
    """The same place, without the line's text."""
    return mark and yaml.Mark(mark.name, mark.index, mark.line, mark.column, None, None)


# --- YAML config redaction (for lynceus-export-config) ---------------------

# Top-level scalar fields in lynceus.yaml whose values are credentials and
# must be scrubbed before sharing an exported config. The set mirrors the
# secret-bearing fields of ``config.Config``: kismet_api_key (Kismet REST
# token), ntfy_auth_token (broker bearer), and ntfy_topic (functions as a
# shared secret on public brokers — see this module's header comment).
# Keep in sync with config.Config: a new credential field added there
# without a matching entry here would silently round-trip raw in exports.
_SECRET_FIELDS: tuple[str, ...] = (
    "kismet_api_key",
    "ntfy_auth_token",
    "ntfy_topic",
)

# Sentinel value the redactor writes in place of secrets. Operators
# restoring an export replace this verbatim with the real credential
# before restarting the daemon.
REDACTED_PLACEHOLDER = "<REDACTED>"


class RedactionFailure(RuntimeError):
    """Raised when a config file cannot be proven free of secrets.

    Deliberately an exception rather than a warning. Every other outcome in
    this module ends with a file inside a shareable archive, so a failure that
    merely logs would be a failure that ships.
    """

# Both accept ``scheme://user:pass@host/...``, and the Kismet one guards the
# capture API.
_URL_FIELDS: tuple[str, ...] = ("ntfy_url", "kismet_url")

#: What an address may look like to be shared: nothing in it can be a login. One
#: without its http:// is a mistake worth seeing, but a lone word can be a topic.
_PLAIN_ADDRESS_RE = re.compile(
    r"(?P<server>[A-Za-z][A-Za-z0-9+.-]*://(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+)(?::[0-9]{1,5})?"
    r"|[A-Za-z0-9_.-]+(?::[0-9]{1,5}|\.[A-Za-z0-9]+)|localhost)"
    r"(?P<path>/[^\s@?#:]*)?"
)


def _shareable_address(name: str, value: object) -> str:
    """``value`` without login, query and fragment, or the placeholder.

    A path in ``ntfy_url`` is hidden: it is a topic pasted into the wrong place.
    """
    if not isinstance(value, str):
        return REDACTED_PLACEHOLDER
    # An "@" that is still there means the login could not be told apart, and
    # cutting at a "?" or "#" could keep the first half of a password.
    address = url_without_password(value.strip())
    if "@" not in address:
        address = re.split(r"[?#]", address, maxsplit=1)[0]
    plain = _PLAIN_ADDRESS_RE.fullmatch(address)
    if plain is None:
        return REDACTED_PLACEHOLDER
    if name == "ntfy_url" and (plain["path"] or "/") != "/":
        return f"{plain['server']}/{REDACTED_PLACEHOLDER}"
    return address


def _require_settings(filename: str, content: str) -> dict | None:
    """The settings in ``content``, or ``RedactionFailure`` if it holds none.

    Only a parsed file can be checked for what is left in it. The message
    names the place and the kind of problem and quotes nothing from the file.
    """
    try:
        data = load_yaml(content)
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark or exc.context_mark
        why = exc.problem or "YAML error"
        if mark is not None:
            why = f"line {mark.line + 1}, column {mark.column + 1}: {why}"
    except yaml.reader.ReaderError as exc:
        before = content[: exc.position]
        line, column = before.count("\n") + 1, len(before) - before.rfind("\n")
        why = f"line {line}, column {column}: a character YAML does not allow"
    except Exception as exc:  # noqa: BLE001 -- the message could quote the file
        why = type(exc).__name__
    else:
        if data is None or isinstance(data, dict):
            return data
        why = None
    problem = (
        "is not a list of settings (name: value)" if why is None else f"does not parse: {why}"
    )
    raise RedactionFailure(
        f"{filename} {problem}. It was NOT included. --include-secrets keeps it "
        "as it is, for a backup you don't share."
    )


def redact_yaml_config(filename: str, content: str) -> tuple[str, list[str]]:
    """Return ``(redacted_content, redacted_field_names)`` for a config file.

    Only ``lynceus.yaml`` carries credentials in the current schema (see
    ``config.Config``). Other Lynceus config files (``rules.yaml``,
    ``severity_overrides.yaml``, ``allowlist.yaml``, ``allowlist_ui.yaml``)
    have no secret-bearing fields and pass through unchanged with an empty
    field list. Callers record the empty list in the export manifest so the
    receiver can see that those files were considered and found clean,
    rather than skipped.

    ``lynceus.yaml`` is read, cleaned and written again:

    - The value of a secret setting becomes ``<REDACTED>``.
    - An address loses its login, query and fragment, and ``ntfy_url`` its
      path. One that does not look like a plain address after that becomes
      ``<REDACTED>``.
    - A setting Lynceus does not know keeps its name, not its value: it can be
      a secret setting, spelled wrong. So does one whose value is of the wrong
      kind.
    - Any value with an "@" or a secret of this file in it becomes
      ``<REDACTED>``. A secret of fewer than 6 characters is not searched for.
    - Comments are left out. They can hold anything.

    Returns the names of the settings that were changed. For an address the
    entry is ``"ntfy_url:userinfo"``, to tell "login left out" from "value
    masked".

    A ``lynceus.yaml`` that does not parse, or is not a list of settings,
    raises ``RedactionFailure``.
    """
    if Path(filename).name != "lynceus.yaml":
        return content, []
    # Imported here because config.py imports this module.
    from .config import Config

    data = _require_settings(filename, content)
    if not data:
        return "", []
    changed: list[str] = []
    try:
        secrets = _secret_values_in(data)
        _mask(data, Config, secrets, changed)
        cleaned = yaml.safe_dump(
            data,
            sort_keys=False,
            allow_unicode=True,
            width=float("inf"),
            line_break="\r\n" if "\r\n" in content else "\n",
        )
        # Check, then claim: the caller records this file as redacted.
        shared = [text for text in _texts(load_yaml(cleaned)) if text not in Config.model_fields]
    except RecursionError:
        raise RedactionFailure(
            f"could not redact {filename}: it is nested too deeply. The file was NOT included."
        ) from None
    if any(secret in text for text in shared for secret in secrets):
        raise RedactionFailure(
            f"could not redact {filename}: a secret is still in it after redaction. "
            "The file was NOT included."
        )
    return cleaned, changed


def _is_empty(value: object) -> bool:
    """True for a setting left empty, so an unset secret does not look like a hidden one."""
    return value is None or (isinstance(value, str) and not value.strip())


def _mask(
    settings: dict, model: type[BaseModel], secrets: list[str], changed: list[str]
) -> None:
    """Replace what must not be shared in ``settings``, which ``model`` describes."""
    for key, value in list(settings.items()):
        name = str(key)
        field = model.model_fields.get(name)
        if field is None and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
            # An address or a sentence, not the name of a setting.
            del settings[key]
            key = name = REDACTED_PLACEHOLDER
        elif _is_empty(value):
            continue
        kind = field.annotation if field else None
        if isinstance(kind, type) and issubclass(kind, BaseModel) and isinstance(value, dict):
            _mask(value, kind, secrets, changed)
            continue
        shared = value
        if field is None or name in _SECRET_FIELDS or not _is_a(kind, value):
            shared = REDACTED_PLACEHOLDER
        elif name in _URL_FIELDS:
            shared = _shareable_address(name, value)
        if any("@" in text or any(s in text for s in secrets) for text in _texts(shared)):
            shared = REDACTED_PLACEHOLDER
        if REDACTED_PLACEHOLDER in str(shared):
            changed.append(name)
        elif shared != value:
            changed.append(f"{name}:userinfo")
        settings[key] = shared


def _is_a(kind: object, value: object) -> bool:
    try:
        TypeAdapter(kind).validate_python(value)
    except ValidationError:
        return False
    return True


def _texts(node: object) -> Iterator[str]:
    """Every name and value in ``node``, at any depth, as text."""
    if isinstance(node, dict):
        node = [part for pair in node.items() for part in pair]
    if isinstance(node, (list, tuple, set)):
        for item in node:
            yield from _texts(item)
    elif isinstance(node, bytes):  # what YAML's !!binary gives
        yield node.decode("utf-8", "replace")
    elif node is not None:
        yield str(node)


def _secret_values_in(node: object) -> list[str]:
    """Every value held under a secret setting, at any depth.

    Short values are dropped: a two-character value cannot be searched for in a
    config file without matching everything.
    """
    if isinstance(node, list):
        return [found for item in node for found in _secret_values_in(item)]
    if not isinstance(node, dict):
        return []
    found = []
    for key, value in node.items():
        if str(key) in _SECRET_FIELDS:
            texts = (text.strip() for text in _texts(value))
            found += [t for t in texts if len(t) >= 6 and t != REDACTED_PLACEHOLDER]
        else:
            found += _secret_values_in(value)
    return found
