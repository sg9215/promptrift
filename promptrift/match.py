"""Cross-version matching: align V1 and V2 segments.

Strategy (deterministic, bounded):

1. Exact hash matches (SHA-256 over normalized text) -> IDENTICAL pairs.
2. Remaining segments are matched greedily by similarity with three
   cheap gates (length ratio, real_quick_ratio, quick_ratio) before the
   full SequenceMatcher runs, keeping worst-case cost near-linear for
   realistic inputs and bounded for adversarial ones.
3. Similarity >= SIM_THRESHOLD (0.72) -> REWORDED pair; otherwise the
   segments stay REMOVED (old-only) and ADDED (new-only).
4. REORDER is computed over matched pairs by comparing their relative
   order; it is aggregated into one finding by the engine.

The budget: at most MATCH_BUDGET unmatched segments per side take part in
similarity matching (beyond that, the engine reports OVERFLOW honestly
instead of pretending it read everything).
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass, field

from .segmentation import Segment

SIM_THRESHOLD = 0.72
# Max unmatched segments per side entering similarity matching. Worst
# case (all near-miss rewordings) is bounded to a few seconds; anything
# beyond the budget stays unmatched and the engine reports OVERFLOW.
# Exact hash matching is unlimited, so unchanged directives always align.
MATCH_BUDGET = 400


@dataclass
class MatchedPair:
    """A pair of segments considered the same directive, reworded or not."""

    old: Segment
    new: Segment
    ratio: float  # 1.0 for exact matches
    kind: str  # "IDENTICAL" or "REWORDED"
    changed_words: list[str] = field(default_factory=list)


@dataclass
class MatchResult:
    identical: list[MatchedPair]
    reworded: list[MatchedPair]
    removed: list[Segment]  # old-only
    added: list[Segment]  # new-only
    reorder_pairs: list[tuple[str, str]]  # (old sid, new sid) out of order
    budget_dropped: int = 0  # segments beyond MATCH_BUDGET, not similarity-checked


def word_level_changes(old_text: str, new_text: str, cap: int = 30) -> list[str]:
    """Words removed or replaced between two texts (stable order, capped).

    Tokens are compared after punctuation stripping and lowercasing, so
    "it." vs "it!" is no change at all — only real word changes count.
    """

    def tokens(text: str) -> list[str]:
        return [w.strip(".,;:!?\"'()[]{}—–-").lower() for w in text.split()]

    old_words = tokens(old_text)
    new_words = tokens(new_text)
    sm = difflib.SequenceMatcher(a=old_words, b=new_words, autojunk=False)
    changed: list[str] = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ("delete", "replace"):
            changed.extend(old_words[i1:i2])
    seen: set[str] = set()
    unique: list[str] = []
    for word in changed:
        if word and word not in seen:
            seen.add(word)
            unique.append(word)
        if len(unique) >= cap:
            break
    return unique


def _bigram_set(text: str) -> frozenset[str]:
    """Character bigrams of a normalized string (cheap similarity gate)."""
    compact = "".join(text.split())
    if len(compact) < 2:
        return frozenset([compact]) if compact else frozenset()
    return frozenset(compact[i : i + 2] for i in range(len(compact) - 1))


def _best_match(
    target: Segment, candidates: dict[str, Segment], bigram_cache: dict[str, frozenset[str]] | None = None
) -> tuple[Segment, float] | None:
    """Best similarity match for target among candidates (with gates).

    Gate order, cheapest first: length ratio -> bigram Jaccard ->
    real_quick_ratio -> quick_ratio -> full ratio. The bigram gate keeps
    the 1200x1200 worst case fast while never rejecting a pair the full
    ratio would accept above the threshold.
    """
    best: tuple[Segment, float] | None = None
    target_len = len(target.text)
    target_bigrams = _bigram_set(target.text)
    cache = bigram_cache if bigram_cache is not None else {}
    for cand in candidates.values():
        cand_len = len(cand.text)
        # Gate 1: length ratio.
        if cand_len == 0 or target_len == 0:
            continue
        len_ratio = min(target_len, cand_len) / max(target_len, cand_len)
        if len_ratio < 0.45:
            continue
        # Gate 2: bigram Jaccard (cheap upper-bound-ish filter).
        cand_bigrams = cache.get(cand.sid)
        if cand_bigrams is None:
            cand_bigrams = _bigram_set(cand.text)
            cache[cand.sid] = cand_bigrams
        union = len(target_bigrams | cand_bigrams)
        if union == 0 or len(target_bigrams & cand_bigrams) / union < 0.30:
            continue
        sm = difflib.SequenceMatcher(a=target.text, b=cand.text, autojunk=False)
        if not sm.real_quick_ratio() >= SIM_THRESHOLD:
            continue
        if not sm.quick_ratio() >= SIM_THRESHOLD:
            continue
        ratio = sm.ratio()
        if ratio >= SIM_THRESHOLD and (best is None or ratio > best[1]):
            best = (cand, ratio)
    return best


def match_versions(
    old_segments: list[Segment], new_segments: list[Segment]
) -> MatchResult:
    """Align two segment lists. Exact matching groups by content hash with
    counts, so duplicate directives align one-to-one instead of collapsing
    into a dict entry."""
    from collections import defaultdict

    old_groups: dict[str, list[Segment]] = defaultdict(list)
    for s in old_segments:
        old_groups[s.sha256].append(s)
    new_groups: dict[str, list[Segment]] = defaultdict(list)
    for s in new_segments:
        new_groups[s.sha256].append(s)

    identical: list[MatchedPair] = []
    consumed_old: set[int] = set()  # id() of consumed segments
    consumed_new: set[int] = set()

    for sha, olds in old_groups.items():
        news = new_groups.get(sha, [])
        pairs = min(len(olds), len(news))
        for i in range(pairs):
            identical.append(
                MatchedPair(old=olds[i], new=news[i], ratio=1.0, kind="IDENTICAL")
            )
            consumed_old.add(id(olds[i]))
            consumed_new.add(id(news[i]))

    removed = [s for s in old_segments if id(s) not in consumed_old]
    added = [s for s in new_segments if id(s) not in consumed_new]

    # Respect the budget honestly: beyond MATCH_BUDGET per side, leftover
    # segments simply stay unmatched (engine emits OVERFLOW).
    removed_pool = removed[:MATCH_BUDGET]
    added_pool = added[:MATCH_BUDGET]

    reworded: list[MatchedPair] = []
    consumed_new_sids: set[str] = set()
    bigram_cache: dict[str, frozenset[str]] = {}
    for old_seg in removed_pool:
        remaining = {s.sid: s for s in added_pool if s.sid not in consumed_new_sids}
        if not remaining:
            break
        best = _best_match(old_seg, remaining, bigram_cache)
        if best is not None:
            cand, ratio = best
            consumed_new_sids.add(cand.sid)
            reworded.append(
                MatchedPair(
                    old=old_seg,
                    new=cand,
                    ratio=round(ratio, 4),
                    kind="REWORDED",
                    changed_words=word_level_changes(old_seg.text, cand.text),
                )
            )

    reworded_old_sids = {p.old.sid for p in reworded}
    reworded_new_sids = {p.new.sid for p in reworded}
    final_removed = [s for s in removed if s.sid not in reworded_old_sids]
    final_added = [s for s in added if s.sid not in reworded_new_sids]

    # Reorder detection over all matched pairs: compare relative order of
    # (old position, new position). A pair is out of order when another
    # matched pair swaps around it.
    all_pairs = [(p.old, p.new) for p in identical] + [(p.old, p.new) for p in reworded]
    pairs_sorted_by_old = sorted(all_pairs, key=lambda t: int(t[0].sid[1:]))
    reorder_pairs: list[tuple[str, str]] = []
    max_new_pos = -1
    for old_seg, new_seg in pairs_sorted_by_old:
        new_pos = int(new_seg.sid[1:])
        if new_pos < max_new_pos:
            reorder_pairs.append((old_seg.sid, new_seg.sid))
        else:
            max_new_pos = new_pos

    return MatchResult(
        identical=identical,
        reworded=reworded,
        removed=final_removed,
        added=final_added,
        reorder_pairs=reorder_pairs,
        budget_dropped=max(0, len(removed) - len(removed_pool))
        + max(0, len(added) - len(added_pool)),
    )
