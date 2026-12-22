"""Replay a pinned selection history once for multiple build checkpoints."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


_spec = spec_from_file_location('history_patch', Path(__file__).with_name('original-selection-patch.py'))
PATCH = module_from_spec(_spec)
_spec.loader.exec_module(PATCH)
require = PATCH.require


def restore_many(base, patches, requested, *, read):
    """Read verified references once in oldest-first order, checking every intermediate digest.

    Return only requested selections, in request order. Their unchanged nested values are
    shared within this call and must be treated as read-only by the build steps.
    """
    chain = [base, *patches]
    wanted = list(requested)
    require(wanted and all(isinstance(r, dict) and isinstance(r.get('path'), str) and r['path']
                           for r in chain + wanted), 'Expected selection artifact references')
    by_path = {ref['path']: ref for ref in chain}
    require(len(chain) == len(by_path), 'Selection chain repeats an artifact')
    require(all(by_path.get(ref['path']) == ref for ref in wanted),
            'Requested selection is outside the pinned chain')
    keep = {ref['path'] for ref in wanted}
    results = {}
    current = read(base)
    require(isinstance(current, dict) and isinstance(current.get('selected_methods'), dict)
            and isinstance(current.get('selected_classes'), list)
            and isinstance(current.get('selected_function_sha256'), dict), 'Expected a full selection base')
    if base['path'] in keep:
        results[base['path']] = current
    for previous, ref in zip(chain, chain[1:]):
        patch = read(ref)
        require(isinstance(patch, dict) and patch.get('previous_source') == previous,
                'Selection patch has a different parent')
        current = PATCH.restore(patch, read=lambda _, parent=current: parent)
        if ref['path'] in keep:
            results[ref['path']] = current
    return [results[ref['path']] for ref in wanted]
