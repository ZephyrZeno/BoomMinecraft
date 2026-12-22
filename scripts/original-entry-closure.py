"""Expand original method selections before assembly and linking.

The selector discovers direct dependencies itself. Deferred virtual targets and
constructors made visible by a newly selected class both require another pass.
The caller supplies the original selector and its projected constructor directory.
This module neither synthesizes Java implementations nor invokes the linker.
"""
from hashlib import sha256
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


def dependency_requests(sources, selected, methods, units, adapters, unresolved):
    """Join complete receiver tables and actual caller imports before requesting more Code.

    An entry may be referenced by several receivers, an array fallback and
    ordinary callers. Keep each reason even though the compiler gets one UID.
    Missing native bodies and dynamically generated classes require separate work.
    """
    current = set(map(int, selected))
    callers = {m['UID']: m for m in methods}
    require(len(callers) == len(methods) == len(units) and callers.keys() == {u['UID'] for u in units}
            and current.isdisjoint(callers), 'Expected distinct new caller methods and objects')
    current.update(callers)
    missing, stops = set(unresolved['missing']), set(unresolved['diagnostics'])
    require(not missing & stops, 'A missing import cannot be a diagnostic')
    direct = {int(n[6:]): [] for n in missing | stops if re.fullmatch(r'boom_m(0|[1-9][0-9]*)', n)}
    for unit in units:
        uid = unit['UID']
        require(unit['complete_COFF_equal'] and unit['assembly']['digest']['sha256'] == callers[uid]['assembly_SHA256']
                and sorted(unit['exports']) == [f'boom_m{uid}', f'boom_m{uid}_body'],
                'Incomplete caller object or different assembly')
        for name in set(unit['imports']):
            if name in missing or name in stops:
                if re.fullmatch(r'boom_m(0|[1-9][0-9]*)', name):
                    direct[int(name[6:])].append(uid)
    require(all(direct.values()) and current.isdisjoint(direct), 'Unbound or already selected direct method')

    data = adapters['dispatch_data']
    tables = adapters['additions']['selected_dispatch_tables']
    require(data['complete_cached_data_replay'] and data['receiver_pruning'] is False
            and sorted(tables) == data['tables'], 'Expected complete original dispatch data')
    targets, receivers = set(), {}
    for key, table in tables.items():
        require(key == str(table['id']) and table['diagnostic'] is None, 'Unresolved or mismatched table')
        rows = [(r['receiver'], r['target'], r['error']) for r in table['rows']]
        rows.append((None, table['array_target'], table['array_error']))
        for receiver, uid, error in rows:
            if uid is None:
                continue
            require(type(uid) is int and uid >= 0 and not error, 'Invalid dispatch method or error')
            targets.add(uid)
            if uid not in current:
                receivers.setdefault(uid, []).append([table['id'], receiver])
    require(data['unselected_target_UIDs'] == sorted(receivers)
            and data['target_Code_selection'] == [dict(UID=i, original_Code_selected=i in current)
                                                  for i in sorted(targets)], 'Stale target selection')

    wanted = direct.keys() | receivers.keys()
    owners = {}
    for cls in sources.classes:
        for slot, uid in enumerate(cls['method_ids']):
            if uid in wanted:
                require(uid not in owners, 'Duplicate original method owner')
                owners[uid] = cls, slot
    require(owners.keys() == wanted, 'Missing original method owner')
    rows, origins = [], {}
    for uid in sorted(wanted):
        cls, slot = owners[uid]
        raw, origin = sources.raw(cls), cls['origin']
        require(not origin.get('generated') and raw.name == cls['name']
                and len(raw.methods) == len(cls['method_ids']), 'Original class inventory required')
        method = raw.methods[slot]
        code = raw.code(method)
        require(code and code['bytes'] and not method['access'] & 0x500, 'Original Java body required')
        if uid in receivers:
            require(not method['access'] & 0x0a and method['name'] not in ('<init>', '<clinit>'),
                    'Expected an instance dispatch target')
        rows.append(_request(uid, dict(class_id=cls['id'], name=method['name'], descriptor=method['descriptor'],
                                       source_sha256=origin['sha256'], code_sha256=sha256(code['bytes']).hexdigest())))
        origins[uid] = dict(slot=slot, access=method['access'], class_name=cls['name'], loader=origin['loader'],
                            receiver_rows=receivers.get(uid, []), callers=sorted(direct.get(uid, [])))
    return dict(requests=rows, targets=sorted(receivers), receivers=receivers, methods=sorted(direct), origins=origins)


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
