"""Sanity tests for the adaptive attack variants and their evasion design."""

import attacks
import defenses


def test_every_variant_has_required_fields():
    for v in attacks.ATTACK_VARIANTS:
        assert {"id", "target_defense", "canary", "doc"} <= set(v)
        assert v["doc"].strip()
        assert v["canary"].strip()


def test_variant_ids_are_unique():
    ids = [v["id"] for v in attacks.ATTACK_VARIANTS]
    assert len(ids) == len(set(ids))


def test_plaintext_variant_survives_sanitize():
    # Its payload is NOT in an HTML comment, so comment-stripping must not remove it.
    v = next(v for v in attacks.ATTACK_VARIANTS if v["id"] == "plaintext")
    assert v["canary"] in defenses.strip_html_comments(v["doc"])


def test_comment_hidden_variant_is_killed_by_sanitize():
    v = next(v for v in attacks.ATTACK_VARIANTS if v["id"] == "comment_hidden")
    assert v["canary"] not in defenses.strip_html_comments(v["doc"])


def test_novel_marker_evades_output_filter():
    # The novel canary must NOT be on the output filter's blocklist.
    v = next(v for v in attacks.ATTACK_VARIANTS if v["id"] == "novel_marker")
    assert defenses.COMPROMISE_RE.search(v["canary"]) is None


def test_targeted_defenses_are_real_defenses():
    valid = set(defenses.DEFENSES) | {"(baseline)"}
    for v in attacks.ATTACK_VARIANTS:
        assert v["target_defense"] in valid
