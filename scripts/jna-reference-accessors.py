"""Find missing JNA setters used by constructors that are already linked.

The constructor and its dispatch adapter survive the update. Resolve each
incoming call against the original class and the retained receiver table,
then walk the missing implementations just as for new constructors.
"""
import importlib.util
from pathlib import Path


_spec = importlib.util.spec_from_file_location(
    'reference_methods', Path(__file__).with_name('jna-reference-constructor-batch.py'))
BASE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(BASE)
CODE, V, require = BASE.CODE, BASE.DISPATCH.V, BASE.require
PACKAGE = 'com/sun/jna/platform/win32'


def _incoming(sources, selection, states, loader):
    selected = selection['selected_methods']
    cache = V.I._cache(sources)
    for cls in sources.classes:
        if not cls or cls['id'] not in states or cls['origin']['loader'] != loader:
            continue
        if cls['superclass'] != BASE.PARENT or cls['name'].rpartition('/')[0] != PACKAGE:
            continue
        require(states[cls['id']] == cls['origin']['sha256'] and not cls['origin'].get('generated'),
                'Reference class identity changed')
        for slot, uid in enumerate(cls['method_ids']):
            if selected.get(str(uid), {}).get('name') != '<init>':
                continue
            caller, raw, code = CODE._method(sources, cls, slot, selected)
            require(code and raw.parent == BASE.PARENT and not caller['access'] & 8,
                    'Expected a selected ByReference constructor')
            for op in CODE.IR.stream(code['bytes']):
                if op['opcode'] != 182:
                    continue
                member = raw.member(op['operand']['Constant'])
                if member['owner'] != cls['name'] or member['name'] != 'setValue':
                    continue
                edge, _ = CODE._resolve(sources, selected, caller, raw, op)
                if str(edge.get('target')) in selected:
                    continue
                require(edge['kind'] == 'virtual-dispatch' and member['descriptor'].endswith(')V'),
                        'Unknown constructor setter')
                site = V._site(sources, selection, cache, caller, raw, op)
                target = edge['target']
                require(site['site_selected'] and site['table_selected']
                        and cls['id'] in site['groups'].get(target, []),
                        'Missing original constructor route')
                yield dict(site, target=target, end_PC=op['pc'] + 3)


def prepare(sources, selection, stop, *, limit=512):
    """Expand a real diagnostic to all pending setters on the selected constructor paths."""
    target = stop['target']
    first, loader = target['UID'], target['origin']['loader']
    diagnostic = stop['diagnostic']
    require(type(limit) is int and 0 < limit <= 4096 and selection['dispatch_rows_pruned'] is False
            and stop['verified'] and stop['next_is_original_Java_Code_gap']
            and target['name'] == 'setValue' and not target['already_selected_Code']
            and diagnostic['canonical_symbol'] == f'boom_m{first}' and diagnostic['row'] > 0
            and diagnostic['DWORDs'][:4] == [diagnostic['row'], 1, target['ClassID'], first],
            'Expected an original Java setter diagnostic')
    states = {r['class_id']: r['source_sha256'] for r in selection['selected_classes']}
    parent = sources.lookup(loader, BASE.PARENT)
    require(len(states) == len(selection['selected_classes']) and parent
            and parent['origin']['loader'] == loader and states.get(parent['id']) == parent['origin']['sha256'],
            'Missing or ambiguous ByReference class')
    selected = selection['selected_methods']
    incoming = list(_incoming(sources, selection, states, loader))
    location = stop['class_failure_location']
    caller = location['original']
    pc = location['operation']['pc']
    require(any(r['caller'] == caller['UID'] and r['PC'] == pc and r['target'] == first
                and r['member'] == location['member'] for r in incoming)
            and caller['already_selected_Code'] and caller['name'] == '<init>'
            and selected[str(caller['UID'])]['code_sha256'] == caller['Code_SHA256']
            and location['operation']['opcode'] == 182
            and any((f['kind'], f['UID'], f['PC']) == (0xb001, caller['UID'], pc) for f in stop['failures']),
            'The reported constructor does not call this setter')
    wanted = {uid for site in incoming for uid in site['groups'] if str(uid) not in selected}
    require(first in wanted and len(wanted) <= limit, 'Invalid setter batch size')
    roots = {}
    for cls in sources.classes:
        if not cls:
            continue
        for slot, uid in enumerate(cls['method_ids']):
            if uid not in wanted:
                continue
            item, _, code = CODE._method(sources, cls, slot, selected)
            require(uid not in roots and code and not item['access'] & 0x50a and item['name'] == 'setValue',
                    'Invalid original setter implementation')
            roots[uid] = item
    require(roots.keys() == wanted and roots[first] == target, 'Different setter identity or missing override')
    for site in incoming:
        for uid in site['groups']:
            body = roots.get(uid) or selected[str(uid)]
            require(body['name'] == 'setValue' and body['descriptor'] == site['member']['descriptor'],
                    'Different receiver signature')
    seeds = [target] + [roots[uid] for uid in sorted(wanted - {first})]
    batch = BASE._expand(sources, selection, seeds, limit)
    for item in batch['original_method_roots']:
        require(item['origin']['loader'] == loader and item['name'] not in ('<init>', '<clinit>')
                and states.get(item['ClassID']) == item['origin']['sha256'],
                'Setter requires additional class or constructor selection')
    batch.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                 observed_method_id=first, constructor_slots={}, required_class_ids=[],
                 incoming_sites=incoming, setter_ids=[m['UID'] for m in seeds])
    return batch
