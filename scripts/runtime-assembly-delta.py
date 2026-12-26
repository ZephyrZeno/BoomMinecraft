"""Reproduce verified runtime assembly without retaining another full source.

Use the producer's source and its verified projection as inputs. Offsets refer
to characters in the original text, digests to the exact UTF-8 bytes. The
matching heuristic affects patch size only. Both directions must round-trip.
"""
from hashlib import sha256


SCHEMA = 'runtime-assembly-delta-v1'


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _digest(text):
    data = text.encode('utf-8')
    return dict(size=len(data), sha256=sha256(data).hexdigest())


def _common(a, i, b, j):
    """Skip unchanged tables in blocks, then locate the first differing character."""
    limit = min(len(a) - i, len(b) - j)
    start = 0
    while start < limit:
        end = min(start + 65536, limit)
        if a[i + start:i + end] != b[j + start:j + end]:
            while end - start > 1:
                mid = (start + end) // 2
                if a[i + start:i + mid] == b[j + start:j + mid]:
                    start = mid
                else:
                    end = mid
            break
        start = end
    return start


def _next_match(a, i, b, j):
    # Frequently only a capacity, a pointer or the tail of a table changes.
    # Bound the search even for entirely different or highly repetitive data.
    width = 80
    for offset in (0, 8, 32, 128, 512, 2048, 8192):
        for left, right, x, y, swap in ((a, b, i, j, False), (b, a, j, i, True)):
            token = left[x + offset:x + offset + width]
            if len(token) == width:
                pos = right.find(token, y, y + 16384)
                if pos != -1:
                    return (pos, x + offset) if swap else (x + offset, pos)
    return len(a), len(b)


def encode(role, before, after):
    """Capture only the differing spans. Hash both complete texts for replay."""
    _require(isinstance(role, str) and role and isinstance(before, str) and isinstance(after, str)
             and before and after and before != after, 'Expected changed assembly with a role')
    edits = []
    i = j = 0
    while True:
        common = _common(before, i, after, j)
        i += common
        j += common
        if i == len(before) and j == len(after):
            break
        x, y = _next_match(before, i, after, j)
        edits.append(dict(offset=i, before=before[i:x], after=after[j:y]))
        i, j = x, y
    patch = dict(schema=SCHEMA, role=role, base=_digest(before), result=_digest(after), edits=edits)
    _require(apply(role, before, patch) == after and apply(role, after, patch, reverse=True) == before,
             'Runtime assembly round trip failed')
    return patch


def apply(role, source, patch, *, reverse=False):
    """Apply an ordered patch to its exact source, or reverse it against the projection."""
    _require(isinstance(patch, dict) and set(patch) == {'schema', 'role', 'base', 'result', 'edits'}
             and patch['schema'] == SCHEMA and patch['role'] == role and type(reverse) is bool
             and isinstance(patch['edits'], list) and patch['edits'], 'Invalid runtime assembly patch')
    start, end = ('result', 'base') if reverse else ('base', 'result')
    _require(_digest(source) == patch[start], 'Different runtime assembly input')
    cursor = shift = 0
    parts = []
    for row in patch['edits']:
        _require(isinstance(row, dict) and set(row) == {'offset', 'before', 'after'},
                 'Invalid assembly edit')
        offset, old, new = row['offset'], row['before'], row['after']
        _require(type(offset) is int and offset >= 0 and isinstance(old, str) and isinstance(new, str)
                 and old != new, 'Invalid assembly range')
        if reverse:
            offset += shift
            old, new = new, old
            shift += len(old) - len(new)
        _require(cursor <= offset <= len(source) and source.startswith(old, offset),
                 'Changed or overlapping assembly range')
        parts.extend((source[cursor:offset], new))
        cursor = offset + len(old)
    parts.append(source[cursor:])
    output = ''.join(parts)
    _require(_digest(output) == patch[end], 'Different runtime assembly output')
    return output


def advance(role, base, prior, installed, target):
    """Retain one delta from the stable input after a second runtime update.

    The producer edits the currently installed assembly. Verify that it came
    from this exact base and prior patch before using it as the next input.
    Keep the immediate transition for rollback and a bounded replay chain for
    later builds. Returning to the base requires no retained patch.
    """
    _require(isinstance(base, str) and isinstance(installed, str) and isinstance(target, str)
             and base and installed and target, 'Expected non-empty assembly texts')
    _require(apply(role, base, prior) == installed, 'Runtime input differs from installed assembly')
    _require(apply(role, installed, prior, reverse=True) == base, 'Prior assembly is not reversible')
    step = encode(role, installed, target)
    retained = None if target == base else encode(role, base, target)
    return step, retained
