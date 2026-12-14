"""Batch unselected instance methods of the observed class that introduce no more Java calls."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'owner_diagnostics', Path(__file__).with_name('original-entry-diagnostic-batch.py'))
ENTRY = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ENTRY)
CODE, require = ENTRY.CODE, ENTRY.require


def _leaves(sources, selection, target, scheduled, capacity):
    cls = sources.lookup(target['origin']['loader'], target['Class'])
    require(cls and cls['id'] == target['ClassID'] and cls['origin'] == target['origin']
            and len(set(cls['method_ids'])) == len(cls['method_ids']) and target['UID'] in cls['method_ids'],
            'Expected the original declaring class and distinct method slots')
    selected = selection['selected_methods']
    original, _, body = CODE._method(sources, cls, cls['method_ids'].index(target['UID']), selected)
    require(original == target and body and not original['already_selected_Code'],
            'Observed method differs from original declaration')
    extra = []
    for slot, uid in enumerate(cls['method_ids']):
        if len(extra) == capacity:
            break
        if uid in scheduled or str(uid) in selected:
            continue
        item, _, code = CODE._method(sources, cls, slot, selected)
        if not code or item['name'].startswith('<') or item['access'] & 8:
            continue
        # This is a bytecode-level decision. Array, type, field and runtime
        # imports still need the normal compiler and linker checks.
        if any(182 <= op['opcode'] <= 186 for op in CODE.IR.stream(code['bytes'])):
            continue
        extra.append(item)
    return extra


def prepare(sources, selection, stop, *, max_methods=512):
    """Reserve space for all required dependencies first, then fill unused slots in Class order."""
    require(type(max_methods) is int and 0 < max_methods <= 4096, 'Invalid compiler batch size')
    batch = ENTRY.prepare(sources, selection, stop, max_methods=max_methods)
    methods = batch['original_method_roots']
    scheduled = {m['UID'] for m in methods}
    require(not batch['deferred_UIDs'] and len(scheduled) == len(methods) <= max_methods,
            'Incomplete or repeated required methods')
    extra = _leaves(sources, selection, stop['target'], scheduled, max_methods - len(methods))
    added = []
    if extra:
        proof = CODE.discover_roots(sources, selection, extra, max_methods=len(extra))
        added = proof['original_method_roots']
        require(proof['verified'] and not proof['calls'] and not proof['deferred_UIDs']
                and [m['UID'] for m in added] == [m['UID'] for m in extra],
                'Additional methods introduced invocation dependencies')
    result = dict(batch, original_method_roots=methods + added,
                  additional_leaf_ids=[m['UID'] for m in added])
    result['compiler_requests'] = ENTRY.REPLAY.requests(stop, result)
    require(result['compiler_requests'][:len(methods)] == batch['compiler_requests'],
            'Required compiler requests changed')
    return result
