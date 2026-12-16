"""Recover the uninstrumented input of a metadata-only assembly update.

The named-class writers may consume a linked unit that already has Java stack
checks. Keep its new data prefix and the original method bodies. The normal
stack pass must reproduce the entire updated unit byte for byte before reuse.
"""
import importlib.util
from pathlib import Path
import re


spec = importlib.util.spec_from_file_location(
    'metadata_stack', Path(__file__).with_name('assemble-java-stack-budget.py'))
STACK = importlib.util.module_from_spec(spec)
spec.loader.exec_module(STACK)
require = STACK.require
SOURCE = STACK.SOURCE
PROC = re.compile(rb'(?im)^[ \t]*[\w?$@.]+[ \t]+proc\b')


def _boundary(assembly):
    at = assembly.find(SOURCE.DECLARATION)
    require(at >= 0 and assembly.rfind(SOURCE.DECLARATION) == at
            and (at == 0 or assembly[at - 1] == 10), 'Expected one stack helper declaration')
    require(not PROC.search(assembly, 0, at), 'Procedure before the stack helper declaration')
    return at


def project(original, guarded, updated, policy):
    """Verify one existing stack policy and return the fresh logical input and policy."""
    require(all(isinstance(item, bytes) for item in (original, guarded, updated)),
            'Complete original, guarded and updated source bytes required')
    current, measured = SOURCE.project(original, policy['sites'])
    require(current == guarded and measured == policy, 'Original stack projection differs')
    del current
    before, after = _boundary(guarded), _boundary(updated)
    require(guarded[before:] == updated[after:], 'Code following the metadata was modified')
    require(guarded[:before] != updated[:after], 'Expected an updated metadata prefix')
    raw = updated[:after] + original[before:]
    replay, new = SOURCE.project(raw, policy['sites'])
    require(replay == updated, 'Stack replay differs from the generated assembly')
    return raw, new


def recover(io, owner, candidate, plan):
    """Bind a generated unit to the raw input at its exact position in the parent."""
    raw, linked = plan['raw_objects'], plan['objects']
    require(plan['verified'] and linked.count(owner['object']) == 1
            and owner['role'] == candidate['role'] and candidate['complete_COFF_equal']
            and candidate['previous'] == owner['object']
            and candidate['original_assembly'] == owner['assembly'],
            'Wrong linked metadata predecessor')
    index = linked.index(owner['object'])
    rows, _ = STACK._retained((raw, plan), raw)
    require(index in rows and raw[index] == owner['raw_object'] and raw.count(raw[index]) == 1,
            'Expected one guarded metadata owner')
    policy = rows[index]['policy']
    require(STACK.inventory(io.checked(raw[index]).read_bytes()) == policy['sites'],
            'Original method count differs')
    io.checked(owner['object'])
    assembly = io.checked(candidate['assembly']).read_bytes()
    require(assembly == io.checked(candidate['canonical_assembly']).read_bytes(),
            'Paired metadata sources differ')
    source, new = project(io.checked(owner['raw_assembly']).read_bytes(),
                          io.checked(owner['assembly']).read_bytes(), assembly, policy)
    return source, dict(index=index, role=owner['role'], old_policy=policy, policy=new,
                        previous=raw[index], original_assembly=owner['raw_assembly'])
