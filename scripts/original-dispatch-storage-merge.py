"""Compose original class storage and constructor edits with a generated receiver projection.

Both stages must have the same original assembly. Only edits with known anchors
can move. Recovering the complete generated stage by undoing the relocated
edits proves that its additional rows and previously verified procedures survive.
"""
from hashlib import sha256


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(text):
    return sha256(text.encode('utf-8')).hexdigest()


def _position(text, edit):
    before, label = edit['before'], edit['label']
    if before:
        require(text.count(before) == 1, 'Missing or ambiguous source range for ' + label)
        return text.index(before)
    if label == 'Newly selected original CINV records':
        require(text.endswith('\nEND\n'), 'Missing final assembly boundary')
        return len(text) - len('END\n')
    require(label == 'Original constructor dependency imports', 'Unknown insertion anchor')
    return 0


def _apply(text, edits, offset, relocate):
    moved = []
    for edit in edits:
        before, after = edit['before'], edit['after']
        pos = _position(text, edit)
        require(relocate or pos == edit[offset], 'Edit refers to a different base assembly')
        require(after and text[pos:pos+len(before)] == before, 'Invalid assembly edit')
        text = text[:pos] + after + text[pos+len(before):]
        moved.append(dict(edit, **{offset: pos}))
    return text, moved


def restore(text, proof):
    """Undo only the original class and constructor updates on the combined owner."""
    require(digest(text) == proof['combined_sha256'], 'Combined assembly changed')
    for key, offset in [('constructors', 'at'), ('storage', 'offset')]:
        for edit in reversed(proof[key]):
            pos, after = edit[offset], edit['after']
            require(text[pos:pos+len(after)] == after, 'Inverse edit differs')
            text = text[:pos] + edit['before'] + text[pos+len(after):]
    require(digest(text) == proof['generated_sha256'], 'Generated receiver projection changed')
    return text


def compose(base, original, generated, storage, constructors):
    """Require verified original stages and an independently projected generated owner."""
    require(storage['verified'] and storage['complete_source_inverse'] and constructors['verified']
            and constructors['appended_generated_constructor_directory_preserved']
            and not constructors['external_prefix'] and generated != base,
            'Expected original storage and constructor proofs without additional external declarations')
    cells, sites = storage['edits'], constructors['edits']
    require([e['label'] for e in cells] == ['original-initialization-map-batch',
            'source-root-tail-and-counter', 'real-original-Class-and-static-storage']
            and all(e['before'] for e in cells), 'Unexpected class storage edits')
    require(sites and sites[0]['label'] == 'Original constructor directory prefix' and sites[0]['before']
            and [e['label'] for e in sites[1:]] in ([], ['Newly selected original CINV records'],
                 ['Original constructor dependency imports'],
                 ['Newly selected original CINV records', 'Original constructor dependency imports'])
            and all(not e['before'] for e in sites[1:]), 'Unexpected constructor edits')
    stage, _ = _apply(base, cells, 'offset', False)
    require(digest(stage) == constructors['old_Source_sha256'], 'Constructor input differs from class storage')
    reproduced, _ = _apply(stage, sites, 'at', False)
    require(reproduced == original and digest(original) == constructors['new_Source_sha256'],
            'Original stage differs from its verified edits')
    del reproduced, stage
    updated, relocated_cells = _apply(generated, cells, 'offset', True)
    combined, relocated_sites = _apply(updated, sites, 'at', True)
    proof = dict(base_sha256=digest(base), original_sha256=digest(original),
                 generated_sha256=digest(generated), combined_sha256=digest(combined),
                 storage=relocated_cells, constructors=relocated_sites)
    require(restore(combined, proof) == generated, 'Generated stage could not be recovered exactly')
    return combined, proof
