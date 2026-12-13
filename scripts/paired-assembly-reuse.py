"""Reuse previously verified COFF pairs for a new, fully projected ASM unit.

The caller must verify each prior build receipt and qualify the current owner
and inputs before looking up a pair. Reuse preserves the original object and
source references. Link and execution checks still belong to the new build.
"""
import os
from pathlib import Path


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _key(ref):
    digest = ref['digest']
    return digest['size'], digest['sha256']


def _equal(left, right):
    with left.open('rb') as a, right.open('rb') as b:
        while True:
            block = a.read(1 << 20)
            if b.read(1 << 20) != block:
                return False
            if not block:
                return True


def find_pair(plan, owner, candidates, checked):
    """Return an exact earlier pair or None when this unit needs assembly.

    checked(ref) must validate the referenced file against its size and hash.
    A matching but invalid pair is an integrity error, not a cache miss.
    """
    role = plan['role']
    _require(role == owner['role'] and owner['object'] == plan['replaced_object']
             and owner['assembly'] == plan['original_assembly'], 'Stale assembly plan')
    prior = [unit for unit in candidates if unit['role'] == role
             and unit.get('previous') == owner['object']
             and unit.get('original_assembly') == owner['assembly']
             and _key(unit['assembly']) == _key(plan['assembly'])]
    if not prior:
        return None
    _require(len(prior) == 1, 'Ambiguous earlier object pair')
    unit, = prior
    _require(unit['complete_COFF_equal'] is True
             and _key(unit['canonical_assembly']) == _key(plan['assembly']),
             'Earlier pair lacks matching independent assembly')
    base = checked(owner['object'])
    checked(owner['assembly'])
    source = Path(checked(plan['assembly']))
    for field in ('assembly', 'canonical_assembly'):
        _require(_equal(source, Path(checked(unit[field]))), 'Assembly contents changed')
    actual = checked(unit['object'])
    canonical = checked(unit['canonical_object'])
    _require(not os.path.samefile(actual, canonical), 'Independent COFF files required')
    _require(not os.path.samefile(actual, base) and not os.path.samefile(canonical, base),
             'Prior input was mistaken for a new object')
    return unit
