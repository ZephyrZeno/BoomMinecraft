"""Batch missing overrides at a linked invokevirtual without changing dispatch.

Start with a reported original method. Consider other direct subclasses of
its parent in the same archive and class loader. Only an exact receiver row
and unselected original Code can add a sibling to the compilation request.
"""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = _load('original-entry-call-batch')
REPLAY = _load('original-entry-replay')
require = SOURCE.require


def _owner(sources, item):
    origin = item['origin']
    cls = sources.lookup(origin['loader'], item['Class'])
    require(cls and cls['id'] == item['ClassID'] and cls['origin'] == origin
            and not origin.get('generated') and not origin.get('transformed')
            and cls['method_ids'].count(item['UID']) == 1, 'Different original method owner')
    return cls


def _table(sources, selection, stop, linked, location):
    require(stop['verified'] and stop['next_is_original_Java_Code_gap'] and linked['verified']
            and all(stop[k] == linked[k] for k in ('actual_build', 'actual_PE'))
            and selection['dispatch_rows_pruned'] is False, 'Expected a complete matching virtual call graph')
    where = stop['class_failure_locations'][str(location)]
    caller, op, member = where['original'], where['operation'], where['member']
    require(op['opcode'] == 182 and not member['interface'], 'Expected invokevirtual')
    cls = _owner(sources, caller)
    item, raw, code = SOURCE._method(sources, cls, cls['method_ids'].index(caller['UID']),
                                     selection['selected_methods'])
    require(item == caller and item['already_selected_Code'] and code, 'Changed original caller')
    cp = op['operand']['Constant']
    pc = op['pc']
    label = f"boom_batch_call_{cls['id']}_{cp}_182"
    require(any(row == op for row in SOURCE.IR.stream(code['bytes'])) and raw.member(cp) == member,
            'Original call or symbolic reference changed')
    calls = [r for r in linked['calls'] if (r['caller'], r['PC']) == (item['UID'], pc)]
    require(len(calls) == 1 and calls[0]['opcode'] == 182 and calls[0]['label'] == label
            and calls[0]['constant'] == cp and calls[0]['end_PC'] == op['next'],
            'Missing or repeated linked invoke')
    site = selection['selected_dispatch_sites'][label]
    table = selection['selected_dispatch_tables'][str(site['table'])]
    require(site['label'] == label and site['opcode'] == 182 and site['constant'] == cp
            and site['caller_class'] == cls['id'] and item['UID'] in site['caller_methods']
            and site['class_sha256'] == cls['origin']['sha256'] and site['diagnostic'] is None
            and site['descriptor'] == member['descriptor'] and table['id'] == site['table']
            and not table['interface'] and table['diagnostic'] is None
            and table['resolved_method'] == site['resolved_method'], 'Wrong receiver table or caller')
    rows = {r['receiver']: r for r in table['rows']}
    require(len(rows) == len(table['rows']), 'Duplicate receiver ID')
    return member, site, rows


def discover(sources, selection, stop, linked, location, *, max_methods=512):
    """Prepare a bounded request. The additional roots have no execution claim."""
    member, site, rows = _table(sources, selection, stop, linked, location)
    target = stop['target']
    owner = _owner(sources, target)
    parent = owner['superclass']
    origin = owner['origin']
    loader = origin['loader']
    signature = member['name'], member['descriptor']
    require(parent and parent != owner['name'] and signature == (target['name'], target['descriptor']),
            'Incompatible override or parent')
    base = sources.lookup(loader, parent)
    require(base and base['name'] == parent and not base['access'] & 0x210
            and not base['origin'].get('generated') and not base['origin'].get('transformed'),
            'Missing or invalid original superclass')
    selected = selection['selected_methods']
    pending = set(selection['unprovided_diagnostic_symbols'])
    roots = []
    for cls in sources.classes:
        source = cls['origin']
        if (cls['superclass'] != parent or source['loader'] != loader
                or source.get('source_id') != origin['source_id'] or cls['id'] not in rows
                or cls['access'] & 0x600 or source.get('generated') or source.get('transformed')):
            continue
        row = rows[cls['id']]
        if row['error'] or row['target'] is None:
            continue
        raw = sources.raw(cls)
        require(raw.parent == parent and sources.lookup(loader, cls['name']) == cls,
                'Changed superclass or defining loader')
        slots = [i for i, method in enumerate(raw.methods)
                 if (method['name'], method['descriptor']) == signature]
        require(len(slots) <= 1, 'Repeated override declaration')
        if not slots:
            continue
        item, _, body = SOURCE._method(sources, cls, slots[0], selected)
        require(row['target'] == item['UID'], 'Receiver target differs from declaring class')
        if body is None or item['already_selected_Code'] or item['access'] & 0xa:
            continue
        if 'boom_m' + str(item['UID']) in pending:
            roots.append(item)
    require(roots.count(target) == 1 and len(roots) <= max_methods,
            'Missing observed body or too many candidate overrides')
    roots.sort(key=lambda row: (row != target, row['UID']))
    batch = SOURCE.discover_roots(sources, selection, roots, max_methods=max_methods)
    require(not batch['deferred_UIDs'], 'Incomplete sibling dependency walk')
    batch.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                 dispatch_rows_pruned=False, execution_inferred=False, actual_graph_installed=False)
    batch['compiler_requests'] = REPLAY.requests(stop, batch)
    return dict(batch, observed_method=target['UID'], sibling_methods=[r['UID'] for r in roots[1:]],
                parent=base['id'], table=site['table'], site=site['label'])
