"""Extend the selected byte-array VarHandle SET pool without renumbering old sites."""
from collections import Counter
from copy import deepcopy
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(
        'array_replay_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SET = _load('varhandle-bytearray-set-source')
X = _load('original-entry-closure')
require = X.require


def _typed(model, rows):
    types = model['canonical_types']
    return [dict(row, value_type=types[row['value_descriptor']], result_type=types['V']) for row in rows]


def _callers(sites, native, selection, methods, units):
    """Match every invocation, import and original declaration, including shared CP entries."""
    objects = {u['UID']: u for u in units}
    emitted = {m['UID']: m for m in methods}
    require(len(emitted) == len(methods) == len(objects) == len(units) and emitted.keys() == objects.keys(),
            'Expected one paired object per compiled method')
    names = {site['label'] for site in sites}
    require(len(names) == len(sites), 'Repeated SET label')
    calls = {name: set() for name in names}
    for site in sites:
        label = site['label']
        counts = Counter(o['UID'] for o in site['occurrences'])
        require(counts and len(set((o['UID'], o['BCI']) for o in site['occurrences']))
                == len(site['occurrences']), 'Missing or repeated SET invocation')
        for uid, count in counts.items():
            require(uid in objects, 'Missing SET caller object')
            method = emitted[uid]
            identity = X._paired_method(method, objects[uid])
            require(identity == selection['selected_methods'][str(uid)]
                    and identity['class_id'] == site['caller_class']
                    and identity['source_sha256'] == site['original_Class_SHA256'],
                    'Wrong original SET caller or assembly')
            expected = dict(label=label, caller_class=site['caller_class'], caller_method=uid,
                            opcode=182, constant=site['constant'], descriptor=site['callsite_descriptor'],
                            kind='signature_polymorphic_native', implemented=False, resolved_method=native)
            bindings = [b for b in method['bindings'] if b['label'] == label]
            require(bindings == [expected] * count, 'Different SET method, signature or binding multiplicity')
            for occurrence in site['occurrences']:
                if occurrence['UID'] != uid:
                    continue
                require(occurrence['Code_SHA256'] == identity['code_sha256']
                        and occurrence['ordinal'] == method['declared_slot']
                        and occurrence['BCI'] in method['emitted_PCs'],
                        'Different original SET Code, slot or instruction')
            calls[label].add(uid)
    imports = {name: set() for name in names}
    for uid, obj in objects.items():
        for name in names.intersection(obj['imports']):
            imports[name].add(uid)
    require(imports == calls, 'SET calls and machine imports differ')


def extend(model, installed, classes, read_class, selection, methods, units, callers):
    """Regenerate both assembly owners and preserve each existing site's table offset.

    The caller replaces the previous owners together only after assembly,
    relocation and namespace checks. This step does not install new symbols.
    """
    fragment = SET.KERNEL.read_text('utf8')
    original = SET.render(model, fragment)
    require(installed == {k: original[k] for k in ('sites', 'service')},
            'Original SET owners differ from current assembly')
    holders = [c for c in classes if c['name'] == 'java/lang/invoke/VarHandle'
               and c['origin']['loader'] == 'bootstrap']
    require(len(holders) == 1, 'Unique original VarHandle required')
    holder, = holders
    blob = read_class(holder)
    families = []
    for entry in model['receiver_GET_model']['families']:
        cls = classes[entry['runtime_class']]
        families.append(SET.family(cls, read_class(cls), entry, selection))
    require(families == model['families'], 'SET receiver, bounds helper or byte order differs')
    retained = {}
    for site in model['sites']:
        retained.setdefault(site['caller_class'], []).append(site)
    require(callers and len(callers) == len(set(callers)) and not set(callers).intersection(retained),
            'Expected distinct new SET caller classes')
    new = []
    for cid in [*retained, *sorted(callers)]:
        cls = classes[cid]
        require(cls['id'] == cid and not cls['origin'].get('generated'), 'Original SET caller required')
        rows, facts = SET.sites(cls, read_class(cls), holder, blob, selection)
        typed = _typed(model, rows)
        if cid in retained:
            require(typed == retained[cid], 'Original selected SET sites changed')
        else:
            new.extend(typed)
    _callers(new, facts['native_declaration']['UID'], selection, methods, units)
    updated = deepcopy(model)
    updated['sites'].extend(new)
    after = SET.render(updated, fragment)
    require(after['imports'] == original['imports'] and after['exports']['service'] == original['exports']['service']
            and after['exports']['sites'] == original['exports']['sites'] + [s['label'] for s in new]
            and original['sites'].endswith('END\n') and after['sites'].startswith(original['sites'][:-4]),
            'Changed SET service contract or retained wrapper offsets')
    return dict(model=updated, added=new, declaration=facts, assembly=after,
                linked=False, executed=False, actual_graph_installed=False)
