"""Derive LambdaMetafactory requests from the original initializer selection."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'initializer_mixed_factories', Path(__file__).with_name('normal-lambda-mixed-after-named-runtime-source.py'))
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
require = M.require
PROTOCOL = M.C.BOOTSTRAP + '.metafactory' + M.C.DESCRIPTOR


def requests(frontiers, delta, projection, selection):
    """Find unimplemented standard factory calls without accepting other protocols."""
    rows = frontiers['new_rows']
    names = [r['symbol'] for r in rows]
    require(len(set(names)) == len(names) and sorted(names) == sorted(delta['new_diagnostic_symbols']),
            'Missing, repeated or stale initializer diagnostics')
    imports, exports = set(projection['imports']), set(projection['exports'])
    chosen, remaining = [], []
    for row in rows:
        binding = row.get('binding') or {}
        if binding.get('protocol') != PROTOCOL:
            remaining.append(row['symbol'])
            continue
        cid, cp, uid = (binding[k] for k in ('caller_class', 'constant', 'caller_method'))
        require(all(type(value) is int and value >= 0 for value in (cid, cp, uid)) and 0 < cp < 65535,
                'Expected original Class, constant and caller method IDs')
        symbol = f'boom_batch_call_{cid}_{cp}_186'
        require(binding['kind'] == row['kind'] == 'invokedynamic' and binding['opcode'] == 186
                and binding['implemented'] is False and binding['resolved_method'] is None
                and binding['label'] == row['symbol'] == symbol and symbol in imports and symbol not in exports,
                'Expected an unresolved invokedynamic import')
        method = selection['selected_methods'].get(str(uid))
        require(method and method['class_id'] == cid == row['class_id']
                and method['source_sha256'] == row['source_sha256'] and method['code_sha256']
                and uid in delta['new_method_ids']
                and delta['source_map_additions']['selected_methods'].get(str(uid)) == method,
                'Initializer caller differs from the new original Class or Code')
        chosen.append(row)
    return chosen, remaining


def propose(sources, namespace, selection, frontiers, delta, projection, mirrors, class_path, *, prefix):
    """Project classes using the regular mixed backend and bind every request to its actual Code."""
    rows, remaining = requests(frontiers, delta, projection, selection)
    require(rows, 'No eligible standard initializer factories')
    sites = [(row['class_id'], row['binding']['constant']) for row in rows]
    proposal = M.propose(sources, namespace, selection, sites, mirrors, class_path, prefix=prefix)
    bindings = []
    for row, record in zip(rows, proposal['records'], strict=True):
        plan = record['contract']
        b = row['binding']
        member = selection['selected_methods'][str(b['caller_method'])]
        require(plan['binding_label'] == row['symbol'] and plan['host']['class_id'] == row['class_id']
                and plan['host']['origin']['sha256'] == row['source_sha256']
                and plan['factory_descriptor'] == b['descriptor'] and plan['constant'] == b['constant'],
                'Generated factory differs from the original initializer binding')
        M.verify_contract(sources, plan)
        calls = [r for r in M.instructions(plan) if r['method'] == b['caller_method']]
        require(calls and all(r['code_sha256'] == member['code_sha256'] and r['name'] == member['name']
                              and r['descriptor'] == member['descriptor'] for r in calls),
                'No matching original caller instruction')
        bindings.append(dict(symbol=row['symbol'], caller=b['caller_method'], PCs=[r['pc'] for r in calls],
                             implementation=plan['implementation_member']['method'], type_id=record['type_id']))
    return dict(proposal=proposal, bindings=bindings, remaining_diagnostics=remaining,
                lazy_targets=list(frontiers['lazy_targets']), linked=False, executed=False, full_game_ready=False)
