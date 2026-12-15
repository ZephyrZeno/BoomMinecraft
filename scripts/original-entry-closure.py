"""Expand original method selections before assembly and linking.

The selector discovers direct dependencies itself. Deferred virtual targets and
constructors made visible by a newly selected class both require another pass.
The caller supplies the original selector and its projected constructor directory.
This module neither synthesizes Java implementations nor invokes the linker.
"""
import importlib.util
from pathlib import Path
import re


_spec = importlib.util.spec_from_file_location(
    'entry_constructor_dependencies', Path(__file__).with_name('original-constructor-dependencies.py'))
C = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(C)
require = C.require


def _uids(values, label):
    ids = list(values)
    require(all(type(i) is int and 0 <= i <= 0xffffffff for i in ids)
            and len(set(ids)) == len(ids), 'Invalid or duplicate ' + label)
    return ids


def _request(uid, method):
    require(type(method['class_id']) is int and method['class_id'] >= 0
            and all(isinstance(method[k], str) and method[k] for k in ('name', 'descriptor'))
            and all(re.fullmatch('[0-9a-f]{64}', method[k] or '')
                    for k in ('source_sha256', 'code_sha256')), 'Incomplete original method identity')
    return dict(class_id=method['class_id'], method_id=uid, class_sha256=method['source_sha256'],
                code_sha256=method['code_sha256'], name=method['name'], descriptor=method['descriptor'])


def walk(roots, select, *, max_methods=4096):
    """Call select(tuple_of_explicit_UIDs) until both kinds of dependency close.

    Each result contains the delta from the same original base. The selector may
    finish resolving lazy virtual targets before building the constructor view.
    A pass without lazy targets must always supply that view. No partial plan
    is returned on missing bodies, unrelated frontiers, or budget exhaustion.
    """
    explicit = _uids(roots, 'root')
    require(explicit and type(max_methods) is int and len(explicit) <= max_methods,
            'Expected roots within the method budget')
    history, previous, promised = [], {}, {}
    while True:
        step = select(tuple(explicit))
        require(not step['frontiers'] and not any(step['new_native_selections'].values()),
                'Separate provider or diagnostic work required')
        methods = step['methods']
        ids = _uids(methods, 'selected method')
        require(set(explicit) <= methods.keys() and len(ids) <= max_methods,
                'Missing requested method or exceeded method budget')
        current = {i: _request(i, methods[i]) for i in ids}
        require(all(current.get(i) == row for i, row in previous.items()),
                'Previously selected method was removed or changed')
        require(all(current.get(i) == row for i, row in promised.items()),
                'Constructor identity changed during selection')
        labels = list(step['lazy_targets'])
        require(all(isinstance(label, str) and re.fullmatch(r'boom_m(0|[1-9][0-9]*)', label)
                    for label in labels), 'Non-method or malformed lazy target')
        lazy = set(_uids((int(label[6:]) for label in labels), 'lazy target'))
        require(lazy.isdisjoint(current), 'Lazy target already selected')
        added = {}
        if not lazy:
            view = step['constructors']
            candidates = C.requests(view['model'], view['projection'], view['selection'], view['assembly'])
            selected = view['selection']['selected_methods']
            require(all(selected.get(str(i)) == methods[i] for i in ids),
                    'Constructor projection uses a different selection')
            added = {row['method_id']: row for row in candidates}
            require(len(added) == len(candidates) and added.keys().isdisjoint(current),
                    'Unexpected repeated constructor')
            _uids(added, 'constructor')
        new = sorted(lazy | added.keys())
        history.append(dict(explicit=list(explicit), methods=sorted(ids),
                            virtual=sorted(lazy), constructors=sorted(added)))
        if not new:
            return dict(verified=True, rounds=history, requests=[current[i] for i in sorted(ids)],
                        fixed_point=True, linked=False, executed=False)
        require(len(current) + len(new) <= max_methods, 'Expansion exceeds method budget')
        previous, promised = current, added
        explicit.extend(new)
