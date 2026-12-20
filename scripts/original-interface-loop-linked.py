"""Check both incoming calls of an automatically selected interface loop in a linked image."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


_spec = spec_from_file_location('loop_mixed_methods', Path(__file__).with_name('original-mixed-methods-linked.py'))
MIXED = module_from_spec(_spec)
_spec.loader.exec_module(MIXED)
require = MIXED.require


def _incoming(dispatch, caller, pc, path_plan, edges):
    label, tid = dispatch['site'], dispatch['table']
    site, table = path_plan['sites'][label], path_plan['tables'][str(tid)]
    member = dispatch['member']
    require(dispatch['site_selected'] and dispatch['table_selected'] and member['interface']
            and (dispatch['caller'], dispatch['PC']) == (caller, pc)
            and site['opcode'] == 185 and site['label'] == label and caller in site['caller_methods']
            and site['descriptor'] == member['descriptor'] and site['table'] == tid == table['id']
            and table['interface'] and site['resolved_method'] == table['resolved_method'],
            'Loop interface site or dispatch table changed')
    matches = [e for e in edges if (e['caller'], e['PC']) == (caller, pc)]
    require(len(matches) == 1, 'Expected a unique linked interface call')
    edge, = matches
    require(edge['incoming'] and not edge['outgoing'] and edge['end_PC'] == pc + 5
            and edge['label'] == label and edge['table'] == tid
            and edge['call_RVA'] > 0 and edge['adapter_RVA'] > 0, 'Different linked interface call')
    groups, errors, seen = {}, [], set()
    for row in table['rows']:
        receiver, target = row['receiver'], row['target']
        require(receiver not in seen and (target is None) == (row['error'] != 0),
                'Ambiguous or inconsistent loop receiver')
        seen.add(receiver)
        if target is None:
            errors.append(row)
        else:
            groups.setdefault(target, set()).add(receiver)
    require(errors == dispatch['error_rows'] and len(dispatch['groups']) == len(groups),
            'Different interface error rows or implementation count')
    for uid, receivers in groups.items():
        values = dispatch['groups'].get(uid, dispatch['groups'].get(str(uid), ()))
        require(len(values) == len(receivers) and set(values) == receivers,
                'Different interface receiver group')
    return edge, groups


def join(request, path_plan, linked, target):
    """Match the compiler request to the two calls already checked by the PE verifier."""
    loop = request['loop_companion']
    caller, test, read = loop['caller'], loop['predicate_PC'], loop['read_PC']
    predicate, companion = request['incoming_interface'], loop['dispatch']
    peer = loop['target']
    roots = request['compiler_requests'][:2]
    require(not loop['execution_inferred'] and not request['dispatch_rows_pruned']
            and not linked['execution_inferred'] and not linked['paths']['execution_inferred']
            and [r['method_id'] for r in roots] == [target, peer] and target != peer
            and {target, peer} <= linked['entries'].keys() and caller not in linked['entries'],
            'Expected two distinct installed loop roots and a retained caller')
    require(0 <= test and read >= test + 10 and type(loop['local']) is int and loop['local'] >= 0
            and predicate['member']['descriptor'] == '()Z'
            and companion['member']['descriptor'].startswith('()L')
            and companion['member']['descriptor'].endswith(';')
            and predicate['member']['owner'] == companion['member']['owner']
            and all((r['name'], r['descriptor']) == (d['member']['name'], d['member']['descriptor'])
                    for r, d in zip(roots, (predicate, companion))),
            'Different loop method signatures or call positions')
    edges = linked['paths']['calls']
    first, tests = _incoming(predicate, caller, test, path_plan, edges)
    second, reads = _incoming(companion, caller, read, path_plan, edges)
    require(first == linked['retained_call'] and first['call_RVA'] != second['call_RVA']
            and first['adapter_RVA'] != second['adapter_RVA'], 'Loop entry or read adapter differs')
    receivers = tests.get(target, set())
    require(receivers and sorted(receivers) == loop['receivers'] and receivers <= reads.get(peer, set()),
            'The read implementation must cover every predicate receiver')
    return dict(verified=True, caller=caller, predicate=first, read=second, receivers=sorted(receivers),
                predicate_target=target, read_target=peer, execution_inferred=False)


def verify(image, symbols, materialized, assembly, *, request, path_plan, target, **batch):
    """Check the mixed batch and the conditional read against the same executable."""
    result = MIXED.verify(image, symbols, materialized, assembly, path_plan=path_plan,
                          target=target, **batch)
    result['loop'] = join(request, path_plan, result, target)
    return result
