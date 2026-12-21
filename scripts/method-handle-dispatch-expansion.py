"""Rebuild the two MethodHandle directories from the complete DSPV selection.

A directory can lag behind its dispatch owner. Recompute it from all selected
declarations each time, including retained tables. The caller independently
checks the selection against the class archive and physical receiver tables.
"""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


INTERFACE = _load('method-handle-interface-dispatch-source')
VIRTUAL = _load('method-handle-virtual-dispatch-source')
require = INTERFACE.require
KINDS = ('virtual', 'interface')


def _existing(kind, old, new):
    require(old['schema'] == new['schema'] and
            all(old[k] == new[k] for k in ('source_epoch', 'namespace_token')) and
            all(0 < old[k] <= new[k] for k in ('type_capacity', 'method_capacity')),
            'Directory identity, source epoch or namespace changed')
    index = {row['method_uid']: row for row in new['rows']}
    previous = [r['method_uid'] for r in old['rows']]
    require(previous == sorted(set(previous)) and
            all(index.get(row['method_uid']) == row for row in old['rows']),
            'Missing or changed previous dispatch binding')
    if kind == 'interface':
        require(set(old['object_methods']) <= set(new['object_methods']),
                'Object method lost its class dispatch semantics')
    known = set(previous)
    return [row for row in new['rows'] if row['method_uid'] not in known]


def project(selection, declarations, virtual, namespace, prior, *, table_ids, class_symbols):
    """Return both source models, plus only the bindings absent from the previous image."""
    tables = selection['selected_dispatch_tables']
    require(selection['dispatch_rows_pruned'] is False and tables.keys() == table_ids,
            'Every selected dispatch table must have a unique physical owner')
    ordinary, symbols, seen = [], set(), set()
    classes, methods = declarations['classes'], declarations['methods']
    for key, table in tables.items():
        tid, uid = table['id'], table['resolved_method']
        flag = table['interface']
        name = 'boom_batch_vtable' + key
        require(INTERFACE.index(tid, 1 << 32) and key == str(tid) and type(flag) is bool
                and INTERFACE.index(uid, namespace['method_capacity']) and table['diagnostic'] is None
                and (flag, uid) not in seen and name in selection['selected_dispatch_data_sha256'],
                'Duplicate, invalid or unproven dispatch declaration')
        seen.add((flag, uid))
        symbols.add(name)
        if not flag:
            ordinary.append(table)
    dom = dict(source_epoch=virtual['source_epoch'], namespace_token=virtual['namespace_token'],
               type_capacity=namespace['type_capacity'], method_capacity=namespace['method_capacity'])
    v = VIRTUAL.directory_model(ordinary, virtual, namespace, table_symbols=symbols)
    i = INTERFACE.directory_model(selection, classes, methods, **dom, table_symbols=symbols)
    require(not ({r['method_uid'] for r in v['rows']} & {r['method_uid'] for r in i['rows']}),
            'Same declaration in virtual and interface directories')
    for row in v['rows']:
        uid, holder, slot = row['method_uid'], row['holder'], row['declared_slot']
        method, cls = methods[str(uid)], classes[str(holder)]
        origin, symbol = cls['origin'], method['symbol']
        require(method['id'] == uid and method['class_id'] == cls['id'] == holder
                and origin['sha256'] == method['class_sha256'] and origin['loader'] == symbol['loader']
                and cls['name'] == symbol['owner'] and not cls['access'] & 0x200
                and symbol['name'] not in ('<init>', '<clinit>') and symbol['descriptor'].startswith('(')
                and INTERFACE.index(slot, len(cls['method_ids'])) and cls['method_ids'][slot] == uid,
                'Virtual selector differs from original declaring class or method')
    models = dict(virtual=v, interface=i)
    added = {}
    for kind, model in models.items():
        require(all('boom_t' + str(r['holder']) in class_symbols for r in model['rows']),
                'No physical Class provider for a dispatch constraint')
        added[kind] = _existing(kind, prior[kind], model)
    return models, added


def assembly(kind, model):
    require(kind in KINDS, 'Unknown dispatch directory')
    api = VIRTUAL if kind == 'virtual' else INTERFACE
    return api.directory_assembly(model)
