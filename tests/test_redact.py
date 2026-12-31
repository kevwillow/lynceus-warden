"""Tests for the shared ntfy redaction helpers."""

from __future__ import annotations

import base64

import pytest
import yaml

from lynceus.redact import (
    REDACTED_PLACEHOLDER,
    RedactionFailure,
    redact_ntfy_topic,
    redact_topic_in_url,
    redact_yaml_config,
)

# ---------- redact_ntfy_topic ----------------------------------------------


def test_redact_topic_none_returns_empty():
    assert redact_ntfy_topic(None) == ""


def test_redact_topic_empty_returns_empty():
    assert redact_ntfy_topic("") == ""


def test_redact_topic_short_4_chars_fully_masked():
    # < 6 chars collapses to "•••" so no portion of the secret leaks.
    out = redact_ntfy_topic("abcd")
    assert out == "•••"
    assert "abcd" not in out


def test_redact_topic_short_5_chars_fully_masked():
    out = redact_ntfy_topic("abcde")
    assert out == "•••"
    assert "abcde" not in out


def test_redact_topic_6_chars_keeps_prefix_and_suffix():
    out = redact_ntfy_topic("abcdef")
    # First 4 + bullets + last 2.
    assert out == "abcd•••ef"


def test_redact_topic_8_chars():
    out = redact_ntfy_topic("topic-42")
    assert out == "topi•••42"


def test_redact_topic_16_chars():
    out = redact_ntfy_topic("lynceus-deadbeef")
    assert out == "lync•••ef"
    # Middle is masked; full secret is not present.
    assert "lynceus-deadbeef" not in out
    assert "deadbe" not in out


def test_redact_topic_64_chars():
    topic = "a" * 60 + "wxyz"
    out = redact_ntfy_topic(topic)
    assert out == "aaaa•••yz"
    assert topic not in out


def test_redact_topic_unicode():
    # Topic of 6+ chars including unicode — first 4 + bullets + last 2,
    # operating on Python str semantics (code points, not bytes).
    out = redact_ntfy_topic("CaféStrasse")
    assert out.startswith("Café")
    assert out.endswith("se")
    assert "•••" in out


# ---------- redact_topic_in_url --------------------------------------------


def test_redact_url_bare_host_unchanged():
    assert redact_topic_in_url("https://ntfy.sh") == "https://ntfy.sh"


def test_redact_url_root_path_unchanged():
    assert redact_topic_in_url("https://ntfy.sh/") == "https://ntfy.sh/"


def test_redact_url_replaces_final_segment():
    out = redact_topic_in_url("https://ntfy.sh/lynceus-deadbeef")
    assert out == "https://ntfy.sh/lync•••ef"
    assert "lynceus-deadbeef" not in out


def test_redact_url_short_topic_fully_masked():
    out = redact_topic_in_url("https://ntfy.sh/abcd")
    assert out == "https://ntfy.sh/•••"
    assert "abcd" not in out


def test_redact_url_preserves_query_string():
    out = redact_topic_in_url("https://ntfy.sh/lynceus-deadbeef?priority=high")
    assert out == "https://ntfy.sh/lync•••ef?priority=high"
    assert "lynceus-deadbeef" not in out


def test_redact_url_preserves_fragment():
    out = redact_topic_in_url("https://ntfy.sh/lynceus-deadbeef#tab")
    assert out == "https://ntfy.sh/lync•••ef#tab"


def test_redact_url_preserves_query_and_fragment():
    out = redact_topic_in_url("https://ntfy.sh/lynceus-deadbeef?p=1#x")
    assert out == "https://ntfy.sh/lync•••ef?p=1#x"


def test_redact_url_preserves_trailing_slash():
    out = redact_topic_in_url("https://ntfy.sh/lynceus-deadbeef/")
    assert out == "https://ntfy.sh/lync•••ef/"


def test_redact_url_self_hosted_with_port():
    out = redact_topic_in_url("http://ntfy.example.invalid:8080/my-secret-topic")
    assert out == "http://ntfy.example.invalid:8080/my-s•••ic"
    assert "my-secret-topic" not in out


def test_redact_url_empty_string_returns_empty():
    assert redact_topic_in_url("") == ""


def test_redact_url_none_returns_empty():
    assert redact_topic_in_url(None) == ""


def test_redact_url_malformed_no_scheme_does_not_raise():
    # Contract is "never raise on weird input." urlsplit puts a no-scheme
    # input into the path, so the helper applies the topic redaction to
    # whatever final segment it finds. The exact rendering is implementation
    # detail; the important property is that no exception escapes.
    out = redact_topic_in_url("garbage")
    assert "•••" in out


def test_redact_url_just_a_slash_returns_unchanged():
    assert redact_topic_in_url("/") == "/"


@pytest.mark.parametrize(
    "url",
    [
        "https://ntfy.sh/lynceus-supersecret",
        "https://self-hosted.example/lynceus-supersecret",
        "https://ntfy.sh/lynceus-supersecret?priority=high",
        "https://ntfy.sh/lynceus-supersecret/",
    ],
)
def test_redact_url_never_contains_raw_topic(url):
    out = redact_topic_in_url(url)
    assert "lynceus-supersecret" not in out
    assert "supersecret" not in out


# ---------- redact_yaml_config ---------------------------------------------


def test_redact_yaml_only_lynceus_yaml_is_inspected():
    # Other config files have no secret-bearing fields; pass through.
    body = "rules:\n  - name: x\n    secret_token: nope\n"
    redacted, fields = redact_yaml_config("rules.yaml", body)
    assert redacted == body
    assert fields == []


def test_redact_yaml_passes_path_basename():
    # Caller may pass a full path; only the basename governs the decision.
    body = "kismet_api_key: leaked\n"
    redacted, fields = redact_yaml_config("/etc/lynceus/lynceus.yaml", body)
    assert "leaked" not in redacted
    assert REDACTED_PLACEHOLDER in redacted
    assert fields == ["kismet_api_key"]


def test_redact_yaml_masks_kismet_api_key():
    body = (
        "kismet_url: http://127.0.0.1:2501\n"
        "kismet_api_key: deadbeefcafe1234\n"
        "location_id: home\n"
    )
    redacted, fields = redact_yaml_config("lynceus.yaml", body)
    assert "deadbeefcafe1234" not in redacted
    assert f"kismet_api_key: {REDACTED_PLACEHOLDER}\n" in redacted
    assert "kismet_url: http://127.0.0.1:2501\n" in redacted
    assert "location_id: home\n" in redacted
    assert fields == ["kismet_api_key"]


def test_redact_yaml_masks_ntfy_auth_token_and_topic():
    body = (
        "ntfy_url: https://ntfy.sh\n"
        "ntfy_topic: lynceus-supersecret\n"
        "ntfy_auth_token: tk_abcdef\n"
    )
    redacted, fields = redact_yaml_config("lynceus.yaml", body)
    assert "lynceus-supersecret" not in redacted
    assert "tk_abcdef" not in redacted
    # ntfy_url has no userinfo and no path-embedded topic -> unchanged.
    assert "ntfy_url: https://ntfy.sh\n" in redacted
    assert fields == ["ntfy_topic", "ntfy_auth_token"]


def test_redact_yaml_preserves_quoted_value():
    # Quoted scalars are still recognized; the value (with quotes) is
    # replaced wholesale by the placeholder.
    body = 'kismet_api_key: "deadbeefcafe1234"\n'
    redacted, fields = redact_yaml_config("lynceus.yaml", body)
    assert "deadbeefcafe1234" not in redacted
    assert fields == ["kismet_api_key"]


def test_redact_yaml_empty_value_passes_through():
    # An empty / null secret value is not a secret — leave it alone so
    # the receiver can tell "operator didn't set this" apart from
    # "operator set this and we scrubbed it".
    body = (
        "kismet_api_key:\n"
        "ntfy_auth_token: null\n"
        "ntfy_topic: ~\n"
    )
    redacted, fields = redact_yaml_config("lynceus.yaml", body)
    assert yaml.safe_load(redacted) == yaml.safe_load(body)
    assert fields == []


def test_redact_yaml_leaves_comments_out():
    # A comment can hold an old key, a password or an address with a login,
    # and nothing can tell which text is one.
    body = (
        "# Top comment\n"
        "kismet_url: http://127.0.0.1:2501  # broker\n"
        "kismet_api_key: secrettoken\n"
        "\n"
        "# trailing notes\n"
    )
    redacted, fields = redact_yaml_config("lynceus.yaml", body)
    assert redacted == (
        f"kismet_url: http://127.0.0.1:2501\nkismet_api_key: {REDACTED_PLACEHOLDER}\n"
    )
    assert fields == ["kismet_api_key"]


def test_redact_yaml_indented_lookalike_not_redacted():
    # Text that only looks like a secret setting is not one.
    body = (
        "kismet_url: http://127.0.0.1:2501\n"
        "location_label: |\n"
        "  kismet_api_key: not-a-real-field\n"
    )
    redacted, fields = redact_yaml_config("lynceus.yaml", body)
    assert fields == []
    assert yaml.safe_load(redacted) == yaml.safe_load(body)


_LOGIN = "http://operator:madeup-password@10.0.0.9:2501"


@pytest.mark.parametrize(
    "body, place",
    [
        (f"kismet_url: {_LOGIN}\n  kismet_api_key: x\n", "line 2, column"),
        (f'kismet_url: "{_LOGIN}\n', "line 2, column"),
        (f"kismet_url:{_LOGIN}\nlocation_id: home\n", "line 2, column"),
        (f"kismet_url: {_LOGIN}\n---\nlocation_id: home\n", "line 2, column"),
        (f"kismet_url: {_LOGIN}\nstarted: 2026-02-30\n", "line 2, column"),
        (f"kismet_url: {_LOGIN}\ncount: !!int madeup-password\n", "line 2, column"),
        (f"kismet_url: {_LOGIN}\nflag: !!bool madeup-password\n", "line 2, column"),
        (f"kismet_url: {_LOGIN}\nnote: \x07\n", "line 2, column 7"),
        ("kismet_url: " + "[" * 5000 + "\n", "RecursionError"),
    ],
    ids=[
        "indent", "open-quote", "no-space", "two-documents", "bad-date",
        "bad-int", "bad-bool", "control-character", "too-deep",
    ],
)
def test_a_file_that_does_not_parse_is_refused(body, place):
    with pytest.raises(RedactionFailure) as raised:
        redact_yaml_config("lynceus.yaml", body)
    message = str(raised.value)
    assert "does not parse" in message
    assert place in message
    assert "--include-secrets" in message
    assert "madeup" not in message and "operator" not in message


@pytest.mark.parametrize(
    "body",
    [f"kismet_url {_LOGIN}\n", f"- {_LOGIN}\n", f"{_LOGIN}\n"],
    ids=["missing-colon", "list", "bare-address"],
)
def test_a_file_that_is_not_a_list_of_settings_is_refused(body):
    with pytest.raises(RedactionFailure) as raised:
        redact_yaml_config("lynceus.yaml", body)
    assert "--include-secrets" in str(raised.value)
    assert "madeup" not in str(raised.value)


@pytest.mark.parametrize("body", ["", "# nothing set\n"])
def test_an_empty_file_is_still_exported(body):
    assert redact_yaml_config("lynceus.yaml", body) == ("", [])


def test_redact_yaml_strips_ntfy_url_userinfo():
    body = "ntfy_url: https://user:pass@ntfy.example/\n"
    redacted, fields = redact_yaml_config("lynceus.yaml", body)
    assert "user:pass" not in redacted
    assert "https://ntfy.example/" in redacted
    assert fields == ["ntfy_url:userinfo"]


def test_redact_yaml_ntfy_url_without_userinfo_unchanged():
    body = "ntfy_url: https://ntfy.sh\n"
    redacted, fields = redact_yaml_config("lynceus.yaml", body)
    assert redacted == body
    assert fields == []


def test_redact_yaml_preserves_crlf_line_endings():
    body = "kismet_api_key: secrettoken\r\nlocation_id: home\r\n"
    redacted, fields = redact_yaml_config("lynceus.yaml", body)
    assert "secrettoken" not in redacted
    # Both lines keep their CRLF endings.
    assert redacted.endswith("\r\n")
    assert "\r\n" in redacted.split(REDACTED_PLACEHOLDER, 1)[1]
    assert fields == ["kismet_api_key"]


def test_redact_yaml_idempotent():
    # Running the redactor twice yields the same result and reports the
    # field already-redacted as still redacted (the placeholder is not in
    # the empty-token set, so it's masked again to itself).
    body = "kismet_api_key: secrettoken\n"
    once, fields1 = redact_yaml_config("lynceus.yaml", body)
    twice, fields2 = redact_yaml_config("lynceus.yaml", once)
    assert twice == once
    assert fields1 == ["kismet_api_key"]
    # Second pass replaces "<REDACTED>" with "<REDACTED>" — semantically
    # a no-op but the field is still reported, which is fine and harmless.
    assert fields2 == ["kismet_api_key"]


def test_redact_yaml_multiple_fields_reported_in_file_order():
    body = (
        "kismet_api_key: a\n"
        "location_id: home\n"
        "ntfy_topic: b\n"
        "ntfy_auth_token: c\n"
    )
    _, fields = redact_yaml_config("lynceus.yaml", body)
    assert fields == ["kismet_api_key", "ntfy_topic", "ntfy_auth_token"]


# ---------------------------------------------------------------------------
# The export bundle's documented third purpose is "sharing a sanitized snapshot
# with the maintainer for support". A cold read of that surface found TEN of
# ELEVEN YAML spellings of the same credential surviving redaction — and four
# of them were REPORTED in `redacted_fields` as though they had been removed.
#
# ⭐ The docstring disclosed the block-scalar limitation honestly. What it did
# not disclose is that the limitation was announced as a SUCCESS: a manifest
# saying `redaction_applied: true` over a live Kismet token is worse than one
# saying nothing, because the operator hands the archive over on the strength
# of it. The fix is not a better regex — it is refusing to claim what has not
# been verified.
# ---------------------------------------------------------------------------

_SECRET = "SUPERSECRET123"


@pytest.mark.parametrize(
    "label,content",
    [
        ("plain", f"kismet_api_key: {_SECRET}\n"),
        ("indented under a parent", f"capture:\n  kismet_api_key: {_SECRET}\n"),
        ("quoted key", f'"kismet_api_key": {_SECRET}\n'),
        ("flow mapping", f"{{kismet_api_key: {_SECRET}}}\n"),
        ("block scalar", f"kismet_api_key: |\n  {_SECRET}\n"),
        ("folded scalar", f"kismet_api_key: >\n  {_SECRET}\n"),
        ("value on the next line", f"kismet_api_key:\n  {_SECRET}\n"),
        ("anchor parks it under an innocent key",
         f"cred: &c {_SECRET}\nkismet_api_key: *c\n"),
        ("second document", f"---\na: 1\n---\nkismet_api_key: {_SECRET}\n"),
        ("kismet_url userinfo", f"kismet_url: https://a:{_SECRET}@k.local/\n"),
        ("ntfy_url token in the query", f"ntfy_url: https://ntfy.sh/t?token={_SECRET}\n"),
        ("password containing @", f"ntfy_url: https://a:p{_SECRET}@ss@n.example/t\n"),
        # ⚠️ The DISCRIMINATING case, added because a plant survived without it.
        # The one above puts the secret BEFORE the first '@', so splitting at
        # the first or the last '@' both remove it and the test could not tell
        # a correct implementation from the bug it was written for. Here the
        # secret sits AFTER the first '@': split-at-first leaves it as the new
        # netloc, rsplit-at-last drops it.
        ("secret after the first @ in userinfo",
         f"ntfy_url: https://user:p@{_SECRET}@n.example/t\n"),
    ],
)
def test_no_yaml_spelling_of_a_credential_survives_the_export(label, content):
    """The assertion is on the OUTPUT BYTES, not on the reported field list.

    Reporting is exactly what was wrong: four of these forms named the field in
    `redacted_fields` while the token sat in the file. A test that asserted the
    field list would have passed on every one of them.
    """
    try:
        out, _fields = redact_yaml_config("lynceus.yaml", content)
    except RedactionFailure:
        return  # refusing to emit the file is a correct outcome
    assert _SECRET not in out, f"{label}: credential survived redaction"


@pytest.mark.parametrize(
    "label,content",
    [
        ("no secrets at all", "db_path: /var/lib/lynceus/lynceus.db\n"),
        ("a URL with nothing to strip", "ntfy_url: https://ntfy.sh/\n"),
        ("an explicitly cleared field", "kismet_api_key: null\n"),
    ],
)
def test_a_clean_file_is_not_reported_as_redacted(label, content):
    """The controls, and they are half the guard. Without them a redactor that
    masked everything unconditionally — or claimed every field — would pass the
    parametrised test above. `null` matters on its own: disguising an UNSET
    credential as a redacted one tells the receiver a secret existed."""
    out, fields = redact_yaml_config("lynceus.yaml", content)
    assert fields == [], f"{label}: claimed a redaction that did not happen"
    assert out == content, f"{label}: rewrote a file with nothing to redact"


def test_the_anchor_case_names_the_innocent_key_that_held_the_secret(tmp_path):
    """Scrubbing by VALUE as well as by key name, so the operator is told where
    the credential actually was."""
    out, fields = redact_yaml_config(
        "lynceus.yaml", f"cred: &c {_SECRET}\nkismet_api_key: *c\n"
    )
    assert _SECRET not in out
    assert "cred" in fields and "kismet_api_key" in fields


def test_a_file_that_cannot_be_proven_clean_is_refused_not_shipped(monkeypatch):
    """`RedactionFailure` is an exception rather than a warning on purpose:
    every other outcome in that module ends with a file inside a shareable
    archive, so a failure that merely logged would be a failure that shipped."""
    import lynceus.redact as redact

    monkeypatch.setattr(redact, "_mask", lambda *a, **k: None)  # masks nothing
    with pytest.raises(RedactionFailure) as raised:
        redact_yaml_config("lynceus.yaml", f"kismet_api_key: {_SECRET}\n")
    assert _SECRET[:4] not in str(raised.value)


def test_a_new_secret_bearing_config_field_cannot_be_forgotten():
    """⛔ `_SECRET_FIELDS` was maintained by a comment saying "Keep in sync with
    config.Config". A comment asking a future author to remember is not a
    mechanism — this project has already been bitten by that exact shape twice
    (the `/settings` pattern-type list, the reconciliation counter list).

    Any Config field whose NAME reads like a credential must be either redacted
    or explicitly recorded here as reviewed-and-not-a-secret.
    """
    from lynceus.config import Config
    from lynceus.redact import _SECRET_FIELDS, _URL_FIELDS

    suspicious = [
        name
        for name in Config.model_fields
        if any(t in name.lower() for t in ("key", "token", "secret", "password", "topic", "auth"))
    ]
    reviewed_not_secret: set[str] = {
        # ⛔ A PATH, not a credential. `ui_auth_path` names the file the web UI
        # password hash lives in; the hash itself is never in lynceus.yaml,
        # which is the whole reason it is a separate file (see
        # webui/credentials.py). Redacting the path would hide from a shared
        # config exactly which file an operator needs to protect, so this is
        # reviewed-and-not-a-secret rather than an oversight. It matches the
        # "auth" substring above, which is the guard doing its job.
        "ui_auth_path",
    }
    unhandled = [
        n
        for n in suspicious
        if n not in _SECRET_FIELDS and n not in _URL_FIELDS and n not in reviewed_not_secret
    ]
    assert unhandled == [], (
        "these Config fields look credential-bearing but are neither redacted "
        f"nor recorded as reviewed: {unhandled}"
    )


# ---- URL credentials survive the semantic fallback (blind review 2026-12-12) ----


def test_url_userinfo_is_scrubbed_when_the_semantic_fallback_runs():
    """A block-scalar api key forces the parse-and-redump fallback, which used
    to scrub only _SECRET_FIELDS and re-emit kismet_url's password from the
    ORIGINAL text, while redacted_fields still said kismet_url:userinfo."""
    content = (
        "kismet_url: https://admin:supersecret@kismet.local:2501\n"
        "kismet_api_key: |\n"
        "  abcdefsecretkey\n"
        "ntfy_url: https://ntfy.sh\n"
    )
    out, fields = redact_yaml_config("lynceus.yaml", content)
    assert "supersecret" not in out
    assert "abcdefsecretkey" not in out
    assert "kismet.local:2501" in out
    assert "kismet_url:userinfo" in fields


def test_url_token_in_a_block_scalar_is_not_shipped():
    """The line rewriter can't see a folded URL; the verifier must, by value."""
    content = "ntfy_url: >-\n  https://ntfy.example/t?auth=tok123456\n"
    out, fields = redact_yaml_config("lynceus.yaml", content)
    assert "tok123456" not in out
    assert "ntfy.example" in out


# ---- logins outside the settings that are meant to hold one ----

_PW = "madeup-password"


@pytest.mark.parametrize(
    "body",
    [
        f"location_id: home\n# http://bob:{_PW}@192.0.2.9:2501\n",
        f"location_id: home  # was {_PW}\n",
        f"location_id: home\n#kismet_api_key: {_PW}\n",
        f"location_label: |  # {_PW}\n  home\n",
        f"ui_allowed_hosts:\n  # {_PW}\n  - a.example\n",
        f"kismet_url: bob:{_PW}@192.0.2.9:2501\n",
        f"ntfy_url: bob:{_PW}@ntfy.example\n",
        f"kismet_url: //bob:{_PW}@192.0.2.9:2501\n",
        f"kismet_url: http://bob:{_PW}\n",
        f"kismet_url: 'http://bob:12#{_PW}@192.0.2.9:2501'\n",
        f"kismet_url: http://bob:12/{_PW}@192.0.2.9:2501\n",
        f"kismet_url: 'http://192.0.2.9:2501 {_PW}'\n",
        f"kismet_url: [http://bob:{_PW}@192.0.2.9:2501]\n",
        f"kismet_ur1: http://bob:{_PW}@192.0.2.9:2501\n",
        f"Kismet_url: http://bob:{_PW}@192.0.2.9:2501\n",
        f"kismet_apikey: {_PW}\n",
        f"ntfy: {{token: {_PW}}}\n",
        f"capture: {{token: {_PW}}}\n",
        f"capture: {_PW}\n",
        f"kismet_api_key: {{{_PW}}}\n",
        f"kismet_api_key: [{_PW}]\n",
        f"db_path: http://bob:{_PW}@192.0.2.9:2501\n",
        f"ui_allowed_hosts: ['http://bob:{_PW}@a.example']\n",
        f"kismet_source_locations: {{'http://bob:{_PW}@a.example': home}}\n",
        f"'http://bob:{_PW}@192.0.2.9:2501': x\n",
        f"kismet_api_key: {_PW}-old\nkismet_api_key: new-made-up\n",
        f"ntfy_topic: {_PW}\nlocation_label: my {_PW}\n",
        f"ntfy_topic: |\n  {_PW}\nlocation_label: my {_PW}\n",
        f"ntfy_topic: [{_PW}]\nlocation_label: my {_PW}\n",
        f"ntfy_topic: \"{_PW}'\\\"x\"\nlocation_label: \"my {_PW}'\\\"x\"\n",
        f"kismet_url: http//bob:{_PW}\n",
        f"ntfy_url: {_PW}\n",
        f"kismet_sources: [{{name: wlan0, password: {_PW}}}]\n",
        f"poll_interval_seconds: {_PW}\n",
        f"location_label: !!binary {base64.b64encode(f'bob:{_PW}@h'.encode()).decode()}\n",
    ],
)
def test_a_login_in_an_unexpected_place_is_not_shared(body):
    redacted, _ = redact_yaml_config("lynceus.yaml", body)
    assert "madeup" not in redacted
    assert "bob" not in redacted


def test_a_value_that_holds_itself_is_refused():
    with pytest.raises(RedactionFailure, match="nested too deeply"):
        redact_yaml_config("lynceus.yaml", "kismet_sources: &a [*a]\n")


def test_a_setting_lynceus_does_not_know_keeps_its_name_only():
    # The name shows the spelling mistake, which is what a helper looks for.
    redacted, fields = redact_yaml_config("lynceus.yaml", "kismet_ur1: http://h:2501\n")
    assert redacted == f"kismet_ur1: {REDACTED_PLACEHOLDER}\n"
    assert fields == ["kismet_ur1"]


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:2501",
        "127.0.0.1:2501",
        "http://[::1]:2501/",
        "https://ntfy.example",
        "localhost",
    ],
)
def test_an_address_without_a_login_stays_readable(url):
    for name in ("kismet_url", "ntfy_url"):
        redacted, fields = redact_yaml_config("lynceus.yaml", f"{name}: '{url}'\n")
        assert yaml.safe_load(redacted) == {name: url}
        assert fields == []


@pytest.mark.parametrize("path", ["/alerts-9f3kq2", "//alerts-9f3kq2/", "/a/alerts-9f3kq2?x=1"])
def test_a_topic_pasted_into_the_ntfy_address_is_hidden(path):
    # Lynceus refuses this without ntfy_topic, so it is what people ask about.
    redacted, fields = redact_yaml_config("lynceus.yaml", f"ntfy_url: https://ntfy.sh{path}\n")
    assert yaml.safe_load(redacted) == {"ntfy_url": f"https://ntfy.sh/{REDACTED_PLACEHOLDER}"}
    assert fields == ["ntfy_url"]


@pytest.mark.parametrize("url", ["http://bob:77310462", "bob:77310462"])
def test_a_number_too_long_for_a_port_is_hidden(url):
    redacted, _ = redact_yaml_config("lynceus.yaml", f"kismet_url: {url}\n")
    assert yaml.safe_load(redacted) == {"kismet_url": REDACTED_PLACEHOLDER}


@pytest.mark.parametrize(
    "body",
    [
        "ntfy_topic: !!binary YWxlcnRzLTlmM2txMg==\nlocation_label: alerts-9f3kq2\n",
        "ntfy_topic: alerts-9f3kq2\nlocation_label: !!binary YWxlcnRzLTlmM2txMg==\n",
    ],
)
def test_a_topic_written_as_binary_is_found_in_another_setting(body):
    cleaned, _ = redact_yaml_config("lynceus.yaml", body)
    assert yaml.safe_load(cleaned) == {
        "ntfy_topic": REDACTED_PLACEHOLDER,
        "location_label": REDACTED_PLACEHOLDER,
    }


def test_the_error_for_a_file_that_does_not_parse_quotes_no_tag():
    with pytest.raises(RedactionFailure) as caught:
        redact_yaml_config("lynceus.yaml", "ntfy_topic: !___---___\n")
    assert "___---___" not in str(caught.value)


def test_the_path_of_a_kismet_address_stays():
    body = "kismet_url: https://kismet.example/sub/path\n"
    assert redact_yaml_config("lynceus.yaml", body) == (body, [])


def test_the_host_stays_when_the_login_goes():
    body = f"kismet_url: bob:{_PW}@192.0.2.9:2501\nntfy_url: https://bob:{_PW}@ntfy.example/\n"
    redacted, fields = redact_yaml_config("lynceus.yaml", body)
    assert yaml.safe_load(redacted) == {
        "kismet_url": "192.0.2.9:2501",
        "ntfy_url": "https://ntfy.example/",
    }
    assert fields == ["kismet_url:userinfo", "ntfy_url:userinfo"]


def test_a_topic_named_like_a_folder_or_host_does_not_stop_the_export():
    body = (
        "ntfy_topic: lynceus\n"
        "db_path: /var/lib/lynceus/lynceus.db\n"
        "kismet_url: http://lynceus.local:2501\n"
        "location_id: home\n"
    )
    redacted, fields = redact_yaml_config("lynceus.yaml", body)
    assert yaml.safe_load(redacted) == {
        "ntfy_topic": REDACTED_PLACEHOLDER,
        "db_path": REDACTED_PLACEHOLDER,
        "kismet_url": REDACTED_PLACEHOLDER,
        "location_id": "home",
    }
    assert fields == ["ntfy_topic", "db_path", "kismet_url"]


def test_every_other_known_setting_is_shared_as_it_is():
    """The control: hiding everything would pass the tests above."""
    from lynceus.config import Config

    data = Config(kismet_url="http://127.0.0.1:2501").model_dump(mode="json")
    data["location_label"] = "Küche: \"oben\" " + "lang " * 60
    data["kismet_sources"] = ["wlan0", "hci0"]
    data["kismet_source_locations"] = {"wlan0": "yard", "2": "on"}
    redacted, fields = redact_yaml_config("lynceus.yaml", yaml.safe_dump(data))
    assert yaml.safe_load(redacted) == data
    assert fields == []
    assert "Küche" in redacted
