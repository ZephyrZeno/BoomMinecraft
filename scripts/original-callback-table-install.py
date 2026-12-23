"""Place newly selected, initially empty SAM tables beside the runtime receiver tables.

The original source selection remains intact. Only the object that defines the
table changes, so the usual receiver projector can extend it and check its inverse.
"""
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DATA = _load('original-dispatch-data-source')
LINK = _load('original-callback-linked')
require = LINK.require


def _sha(source):
    return hashlib.sha256(source.encode('ascii')).hexdigest()


def _bridges(sources, records, normal):
    result = {}
    seen = set()
    for record in records:
        cid, plan = record['type_id'], record['contract']
        original = LINK.sam_declarations(sources, plan)
        proof = normal['per_record'][str(cid)]
        require(all(proof[k] == v for k, v in original.items()), 'Changed original SAM declaration')
        uid, iface = original['SAM_original_UID'], original['interface_type_id']
        decls = original['SAM_original_declarations']
        require(len(decls) == 1 and decls[0]['holder'] == iface,
                'Expected a single directly declared callback method')
        bridge = record['methods'][2]
        require(bridge['class_id'] == cid and bridge['original'] is False
                and bridge['access'] & 0x409 == 1 and bridge['id'] not in seen
                and (bridge['name'], bridge['descriptor']) == (plan['sam_name'], plan['sam_descriptor']),
                'Wrong generated callback method')
        seen.add(bridge['id'])
        decl, rows = result.setdefault(uid, (decls[0], []))
        require(decl == decls[0] and (not rows or rows[-1]['receiver'] < cid),
                'Conflicting declaration or repeated callback receiver')
        rows.append(dict(receiver=cid, target=bridge['id']))
    return result


def _uses(table, decl, additions, methods, replay, positions):
    uses = []
    for label, site in additions['selected_dispatch_sites'].items():
        if site['table'] != table['id']:
            continue
        dispatch = site['dispatch']
        require(site['label'] == label and site['opcode'] == 185 and dispatch['interface']
                and site['diagnostic'] is None and site['resolved_method'] == decl['UID']
                and site['descriptor'] == decl['descriptor'] and dispatch['symbolic_owner']
                == dispatch['receiver_constraint'] == dispatch['resolved_owner'] == decl['holder'],
                'Expected a directly resolved invokeinterface site')
        callers = [c for c in replay['original_callers'] if c['label'] == label]
        require([c['UID'] for c in callers] == site['caller_methods'], 'Incomplete callback callers')
        expected = []
        for caller in callers:
            uid = caller['UID']
            method = methods.get(str(uid))
            if method is None:
                continue
            require(method['class_id'] == site['caller_class'] and method['source_sha256'] == site['class_sha256']
                    and method['code_sha256'] == caller['Code_SHA256'], 'Different callback caller Code')
            expected.extend(dict(caller=uid, PC=pc, end_PC=pc + 5, opcode=185, label=label)
                            for pc in caller['PCs'])
        actual = [p for p in positions if p['label'] == label]
        require(expected and sorted(actual, key=lambda p: (p['caller'], p['PC'])) ==
                sorted(expected, key=lambda p: (p['caller'], p['PC'])), 'Different interface call positions')
        uses.extend(actual)
    require(uses, 'No original invokeinterface consumer for callback table')
    return uses


def _fragment(move):
    table = move['table']
    require(table['interface'] and table['rows'] == [] and table['array_target'] is None
            and table['diagnostic'] is None and table['assembly_unit'] is not None,
            'Expected a complete, originally empty interface table')
    text = DATA.D.table_source(table)
    require(_sha(text) == move['sha256'], 'Different original receiver table bytes')
    return text


def _absent(text, tid):
    require(not re.search(rf'\bboom_batch_v(?:table|rows){tid}\b', text),
            'Receiver table already defined or referenced in the wrong unit')


def project(sources, previous, current, adapters, records, normal, owned_symbols):
    """Replay original dispatch data and return a separate assembly plus ownership changes."""
    delta = DATA.A.source_difference(previous, current)
    additions = delta['source_map_additions']
    for key in ('selected_dispatch_sites', 'selected_dispatch_tables', 'selected_dispatch_data_sha256'):
        require(additions[key] == adapters['additions'][key], 'Original dispatch selection changed')
    replay = DATA.project(sources, current, delta)
    data = adapters['dispatch_data']
    require(replay == data and data['complete_cached_data_replay'] and not data['receiver_pruning']
            and not data['unselected_target_UIDs'], 'Expected complete replayed dispatch data')
    bridges = _bridges(sources, records, normal)
    assembly, exports, tables = data['assembly'], list(data['exports']), list(data['tables'])
    moves = []
    for key, table in sorted(additions['selected_dispatch_tables'].items()):
        uid, tid = table['resolved_method'], table['id']
        if uid not in bridges:
            continue
        symbol = 'boom_batch_vtable' + key
        require(key == str(tid) and key not in previous['selected_dispatch_tables']
                and symbol not in owned_symbols and exports.count(symbol) == tables.count(key) == 1,
                'Callback table must be new and uniquely owned')
        decl, rows = bridges[uid]
        sites = _uses(table, decl, additions, current['selected_methods'], data, adapters['positions'])
        move = dict(table=table, sha256=additions['selected_dispatch_data_sha256'][symbol],
                    sites=sites, receivers=rows)
        fragment = _fragment(move)
        require(assembly.count(fragment) == 1, 'Missing or duplicated original callback table')
        assembly = assembly.replace(fragment, '', 1)
        _absent(assembly, tid)
        exports.remove(symbol)
        tables.remove(key)
        moves.append(move)
    require(moves, 'No newly selected callback table')
    return dict(assembly=assembly, exports=exports, imports=list(data['imports']), tables=tables,
                moves=moves, original_sha256=_sha(data['assembly']), inputs=replay['inputs'])


def install(edit, moves):
    """Insert the read-only fragments before the ordinary receiver append pass."""
    require(moves and edit.text.endswith('\nEND\n'), 'Missing runtime dispatch assembly terminator')
    text = ''
    for move in moves:
        _absent(edit.text + text, move['table']['id'])
        text += _fragment(move)
    edit.replace('\nEND\n', '\n' + text + 'END\n', 'Install original callback tables')


def verify(moves, review):
    """Match the resulting receiver interval and entry targets to the generated bridges."""
    for move in moves:
        table = move['table']
        rows = [r for r in review['tables'] if r['id'] == table['id']]
        require(len(rows) == 1 and rows[0]['method'] == table['resolved_method']
                and rows[0]['old_rows'] == 0 and rows[0]['new_rows'] == len(move['receivers'])
                and rows[0]['appended'] == move['receivers'], 'Different installed callback targets')
