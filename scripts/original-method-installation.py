"""Route freshly assembled Java methods to the correct Windows x64 entry directories.

The method selection tracks ordinary diagnostic entries. Constructors have a
separate pending model and reflection directory. Check both physical export
sets before projecting either directory or removing an assembly procedure.
"""
import re


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def plan(methods, patch, machine, code_exports, ordinary_exports, constructor_exports, constructor_model):
    """Match a verified batch to its parent banks, including methods that never had a stop."""
    added = patch['additions']
    selected = added['selected_methods']
    original = machine['original_replay']
    _require(machine['verified'] and machine['all_imports_resolved'] and original['verified']
             and original['methods'] == len(methods) == len(selected) > 0
             and original['initializers'] == 0 and not patch['pending']
             and all(unit['complete_COFF_equal'] for unit in machine['units']) and machine['units'],
             'Expected an assembled original batch with resolved imports')
    exports = set(code_exports)
    _require(len(exports) == len(code_exports) and exports == added['selected_function_sha256'].keys()
             and len(exports) == original['procedures'], 'Combined procedure exports differ from selection')
    ordinary = exports.intersection(ordinary_exports)
    constructors = exports.intersection(constructor_exports)
    _require(ordinary.isdisjoint(constructors) and sorted(ordinary) == patch['retired']
             and sorted(ordinary | constructors) == machine['diagnostic_replacements_required'],
             'Physical diagnostic exports differ from the planned replacements')
    _require(constructor_model['verified'] and constructor_model['diagnostic_only']
             and constructor_model['provided_Java_methods'] == 0, 'Expected pending constructor evidence')
    rows = {}
    for row in constructor_model['rows']:
        name = row['symbol']
        _require(type(row['UID']) is int and row['UID'] >= 0 and name == 'boom_m' + str(row['UID'])
                 and name not in rows and row['Java_implementation_supplied'] is False,
                 'Invalid pending constructor identity')
        rows[name] = row
    _require(rows.keys() & exports == constructors, 'Constructor model and physical entries disagree')

    normal_ids, constructor_ids, entries = [], [], set()
    for method in methods:
        uid, cid = method['UID'], method['Class']
        name = 'boom_m' + str(uid)
        record = dict(class_id=cid, name=method['name'], descriptor=method['descriptor'],
                      source_sha256=method['Class_SHA256'], code_sha256=method['Code_SHA256'])
        _require(type(uid) is int and uid >= 0 and type(cid) is int and cid >= 0
                 and name not in entries and {name, name + '_body'} <= exports
                 and selected.get(str(uid)) == record and not method['access'] & 0x500
                 and method['name'] != '<clinit>', 'Invalid or repeated original method pair')
        entries.add(name)
        if method['name'] == '<init>':
            _require(name not in ordinary and not method['access'] & 8
                     and method['descriptor'].endswith(')V'), 'Invalid constructor target')
            constructor_ids.append(uid)
            if name in rows:
                row = rows[name]
                _require((row['Class'], row['descriptor'], row['original_Class_SHA256'], row['original_Code_SHA256'])
                         == (cid, record['descriptor'], record['source_sha256'], record['code_sha256']),
                         'Pending constructor belongs to different original Code')
        else:
            _require(name not in constructors, 'Ordinary method replaces a constructor')
            normal_ids.append(uid)
    _require({name for name in exports if re.fullmatch(r'boom_m\d+(?:_body)?', name)}
             == entries | {name + '_body' for name in entries}
             and ordinary | constructors <= entries, 'Unexpected method export or diagnostic body')
    return dict(ordinary_ids=sorted(normal_ids), constructor_ids=sorted(constructor_ids),
                ordinary_stops=sorted(ordinary), constructor_stops=sorted(constructors))
