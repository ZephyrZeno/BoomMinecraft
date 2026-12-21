"""Cache only verified member table edits for the next assembly invocation.

NMTH holds reflection data, MHRM holds class and method metadata, and MHCT
holds callable entries. The base of MHCT may already include newly selected
original methods and imports. Each base is identified by its complete digest.
"""
import hashlib
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MEMBERS = _load('derived-class-members-source')
PREFIX = _load('normal-lambda-member-prefix-source')
FORMAT = _load('normal-lambda-member-data-operands-source')
require = MEMBERS.require
KINDS = ('NMTH', 'MHRM', 'MHCT')


def _sha(text):
    return hashlib.sha256(text.encode('utf8')).hexdigest()


def _encode(before, after, proof):
    """Recover the changed ranges from the existing member writer's inverse proof."""
    require(proof['verified'] and proof['complete_source_inverse_equal']
            and _sha(before) == proof['original_SHA256'] and _sha(after) == proof['new_SHA256'],
            'Unverified member assembly')
    shifts, edits = 0, []
    for row in proof['edits']:
        at, old, new = row['old_offset'], row['old_bytes'], row['new_bytes']
        require(all(type(x) is int and x >= 0 for x in (at, old, new)), 'Invalid member range')
        start = at + shifts
        a, b = before[at:at + old], after[start:start + new]
        require(len(a) == old and len(b) == new and _sha(a) == row['old_SHA256']
                and _sha(b) == row['new_SHA256'], 'Member edit differs from writer proof')
        edits.append(dict(offset=at, before=a, after=b, label=row['label']))
        shifts += new - old
    result = dict(base=proof['original_SHA256'], output=proof['new_SHA256'], edits=edits)
    require(_apply(before, result) == after and _apply(after, result, reverse=True) == before,
            'Complete member assembly inverse differs')
    return result


def _apply(text, patch, *, reverse=False):
    start, end = ('output', 'base') if reverse else ('base', 'output')
    require(patch['edits'] and _sha(text) == patch[start], 'Unexpected member assembly input')
    cursor = shift = 0
    parts = []
    for row in patch['edits']:
        pos, old, new = row['offset'], row['before'], row['after']
        require(type(pos) is int and pos >= 0 and isinstance(old, str) and isinstance(new, str),
                'Invalid member edit')
        if reverse:
            pos += shift
            old, new = new, old
        require(cursor <= pos <= len(text) and text[pos:pos + len(old)] == old,
                'Invalid or overlapping member edit')
        parts.extend((text[cursor:pos], new))
        cursor = pos + len(old)
        shift += len(old) - len(new)
    parts.append(text[cursor:])
    result = ''.join(parts)
    require(_sha(result) == patch[end], 'Member assembly digest differs')
    return result


def _check_code(kind, before, after):
    if kind == 'MHCT':
        require('\n.code\n' not in before and '\n.code\n' not in after, 'Data-only call target table required')
    else:
        code = '\n.code\n'
        require(before.count(code) == after.count(code) > 0 and after.endswith(before[before.index(code):]),
                'Existing member instructions changed')


def restore(kind, assembly, recipe):
    """Remove data formatting and recover the full pre-append assembly."""
    require(kind in KINDS and recipe['kind'] == kind and _sha(assembly) == recipe['assembly_sha256'],
            'Wrong member assembly or component')
    raw = FORMAT.restore(assembly, recipe['format']) if kind == 'MHRM' else assembly
    return _apply(raw, recipe['patch'], reverse=True)


def materialize(kind, before, recipe):
    """Reconstruct the exact MASM input, preserving executable source and prior imports."""
    require(kind in KINDS and recipe['kind'] == kind, 'Unexpected member component')
    assembly = _apply(before, recipe['patch'])
    if kind == 'MHRM':
        assembly, line_proof = FORMAT.wrap(assembly)
        require(line_proof == recipe['format'], 'Interface holder data formatting differs')
    else:
        require(recipe['format'] is None, 'Unexpected format changes')
    _check_code(kind, before, assembly)
    require(_sha(assembly) == recipe['assembly_sha256'], 'Stale member assembly')
    return assembly


def project(model, sources):
    """Run the maintained writer and check round trips before caching any component."""
    require(set(sources) == set(KINDS), 'Expected all three member assembly inputs')
    writer, prefix = PREFIX.project(MEMBERS.append_assemblies)
    outputs, proofs = writer(model, sources)
    require(proofs['verified'] and proofs['old_numeric_IDs_unchanged']
            and proofs['old_arrays_are_exact_prefixes'], 'Unverified member directory append')
    result = {}
    for kind in KINDS:
        previous, text = sources[kind], outputs.pop(kind)
        patch = _encode(previous, text, proofs[kind])
        formatting = None
        if kind == 'MHRM':
            text, formatting = FORMAT.wrap(text)
        recipe = dict(kind=kind, patch=patch, format=formatting, assembly_sha256=_sha(text))
        require(materialize(kind, previous, recipe) == text and restore(kind, text, recipe) == previous,
                'Member directory round trip failed')
        result[kind] = recipe
    return dict(components=result, prefix=prefix, writer=proofs)
