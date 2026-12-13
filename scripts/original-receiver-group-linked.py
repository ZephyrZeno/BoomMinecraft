"""Check the original receivers and their method entries after linking a virtual call batch."""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DISPATCH = _load('original-mixed-dispatch-source')
GROUP = _load('original-method-group-linked')
require = GROUP.require


def _key(row):
    return row['caller'], row['PC'], row['site'], row['table']


def verify(image, symbols, model, original, installed, selected, deferred, tables, sites):
    """Join a verified invokevirtual discovery to both physical runtime directories."""
    require(original['verified'] and original['source_only'] and not original['linked'],
            'Original receiver discovery required')
    calls = {_key(row): row for row in original['sites']}
    require(len(calls) == len(original['sites']) and len({key[:2] for key in calls}) == len(calls)
            and sites.keys() == {key[2] for key in calls}, 'Different or repeated original call sites')
    roots = {r['UID']: r for r in original['original_method_roots']}
    require(roots and len(roots) == len(original['original_method_roots'])
            and len(set(deferred)) == len(deferred) and set(deferred) <= roots.keys()
            and original['original_method_roots'][0]['UID'] not in deferred,
            'The observed target must be installed')
    groups = {key: {} for key in calls}
    requested, retained = set(), set()
    for row in original['dispatch_sources']:
        key, uid = _key(row), row['UID']
        require(key in calls and uid not in groups[key], 'Unknown or duplicate receiver group')
        groups[key][uid] = row['receivers']
        if row['status'] == 'selected':
            require(str(uid) in installed and selected.get(str(uid)) == installed[str(uid)],
                    'Existing method changed')
            retained.add(uid)
        else:
            require(row['status'] == 'request' and uid in roots and str(uid) not in installed,
                    'Expected an original Java method request')
            requested.add(uid)
        require((str(uid) not in selected) == (uid in deferred), 'Incorrect diagnostic selection')
        method = selected.get(str(uid), roots.get(uid))
        signature = calls[key]['member']
        require((method['name'], method['descriptor']) == (signature['name'], signature['descriptor']),
                'Virtual method signature differs')
    require(requested == roots.keys(), 'Unreferenced original method request')
    for key, call in calls.items():
        caller, _, label, table = key
        site = sites[label]
        require(site['table'] == table and caller in site['caller_methods'] and site['opcode'] == 182
                and site['descriptor'] == call['member']['descriptor'], 'Wrong virtual caller or table')
        definition = tables[str(table)]
        require(definition['array_target'] is None and not definition['interface'],
                'Expected non-interface dispatch without array implementation')
        actual, errors, receivers = {}, [], set()
        for row in definition['rows']:
            require(row['receiver'] not in receivers, 'Repeated receiver')
            receivers.add(row['receiver'])
            if row['target'] is None:
                errors.append(row)
            else:
                require(row['error'] == 0, 'Unexpected error for callable receiver')
                actual.setdefault(row['target'], []).append(row['receiver'])
        require(actual == groups[key] and errors == call['error_rows'],
                'Incomplete original receiver or error rows')

    dispatch = DISPATCH.verify_linked(image, symbols, tables, sites)
    entries = GROUP.verify(image, symbols, model, sorted(requested | retained), selected)
    for entry in entries:
        uid = entry['UID']
        if uid in roots:
            source = roots[uid]
            require(entry['Class'] == source['ClassID'], 'Wrong defining class')
            if uid not in deferred:
                method = selected[str(uid)]
                require((method['source_sha256'], method['code_sha256']) ==
                        (source['origin']['sha256'], source['Code_SHA256']), 'Wrong original Class or Code')
    return dict(dispatch=dispatch, retained=sorted(retained), promoted=sorted(requested - set(deferred)),
                deferred=sorted(deferred), entries=entries)
