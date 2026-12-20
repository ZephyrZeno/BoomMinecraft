"""Store incremental original-method selections against a verified full parent."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path


spec = spec_from_file_location('selection_delta', Path(__file__).with_name('original-source-delta.py'))
SOURCE = module_from_spec(spec)
spec.loader.exec_module(SOURCE)
require = SOURCE.require
LISTS = ('requested_method_roots', 'exports')
DIAGNOSTICS = 'unprovided_diagnostic_symbols'


def _digest(selection):
    # Dict insertion order is immaterial. List order, including receiver rows, is exact.
    return sha256(json.dumps(selection, sort_keys=True, separators=(',', ':'),
                             allow_nan=False).encode('utf8')).hexdigest()


def create(parent, current, *, read):
    """read(ref) must verify the parent artifact and return its decoded selection."""
    previous = read(parent)
    delta = SOURCE.source_difference(previous, current)
    allowed = {*SOURCE.MAPS, *LISTS, DIAGNOSTICS, 'selected_classes'}
    require(previous.keys() == current.keys() and set(LISTS) <= previous.keys()
            and set(delta['changed_top_level_keys']) <= allowed,
            'Selection contains other metadata changes')
    tails = {}
    for key in LISTS:
        old, new = previous[key], current[key]
        require(isinstance(old, list) and isinstance(new, list) and new[:len(old)] == old,
                'Selection list was reordered or shortened')
        tails[key] = new[len(old):]
    classes = current['selected_classes']
    require(classes[:len(previous['selected_classes'])] == previous['selected_classes'],
            'Class order changed')
    require(current[DIAGNOSTICS] == sorted(set(current[DIAGNOSTICS])),
            'Expected distinct ordered diagnostic symbols')
    return dict(schema=1, previous_source=parent, selection_sha256=_digest(current),
                additions={k: v for k, v in delta['source_map_additions'].items() if v},
                classes=classes[len(previous['selected_classes']):], tails=tails,
                retired=delta['removed_diagnostic_symbols'], pending=delta['new_diagnostic_symbols'])


def restore(patch, *, read):
    """Reconstruct a complete selection without modifying its full parent."""
    require(isinstance(patch, dict) and patch.keys() == {
                'schema', 'previous_source', 'selection_sha256', 'additions',
                'classes', 'tails', 'retired', 'pending'}
            and type(patch['schema']) is int and patch['schema'] == 1
            and isinstance(patch['additions'], dict) and isinstance(patch['tails'], dict)
            and all(isinstance(patch[k], list) for k in ('classes', 'retired', 'pending'))
            and all(isinstance(s, str) for k in ('retired', 'pending') for s in patch[k]),
            'Invalid selection patch')
    previous = read(patch['previous_source'])
    current = dict(previous)
    for key, rows in patch['additions'].items():
        require(key in SOURCE.MAPS and key in previous and isinstance(rows, dict) and rows
                and previous[key].keys().isdisjoint(rows), 'Changed or unsupported selection map')
        current[key] = {**previous[key], **rows}
    require(patch['tails'].keys() == set(LISTS)
            and all(isinstance(patch['tails'][k], list) for k in LISTS), 'Invalid selection list')
    for key in LISTS:
        current[key] = previous[key] + patch['tails'][key]
    current['selected_classes'] = previous['selected_classes'] + patch['classes']
    symbols = set(previous[DIAGNOSTICS])
    current[DIAGNOSTICS] = sorted((symbols - set(patch['retired'])) | set(patch['pending']))
    delta = SOURCE.source_difference(previous, current)
    require(delta['removed_diagnostic_symbols'] == patch['retired']
            and delta['new_diagnostic_symbols'] == patch['pending'], 'Different diagnostic changes')
    require(_digest(current) == patch['selection_sha256'], 'Restored selection digest differs')
    return current
