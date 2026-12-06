"""Count independently qualified compiler-owned tables in complete SAM coverage.

Original call-site tables are still projected in full. A public abstract SAM
can also be implemented by a compiler-owned declaration table, without claiming
an original Java caller. Every such table must be rebuilt and replayed against
the complete current namespace before it contributes to the coverage gate.
"""
import importlib.util
import json
from pathlib import Path
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


T = load('owned_SAM_complete_Class_selector', 'instance-handle-dispatch-source.py')
J = load('owned_SAM_original_inherited_projection', 'normal-lambda-inherited-dispatch-source.py')
I, H, B = J.I, J.H, J.I.B
require = T.require


def coverage(records, declarations, qualification, namespace_ref):
    require(qualification['verified'] and qualification['independent_Class_selection']
            and qualification['namespace'] == namespace_ref and not qualification['game_execution_proven'],
            'Exact current independently selected compiler-owned table epoch required')
    ns = json.loads(T.A.checked(namespace_ref).read_bytes())
    canonical = ns['new_normal_additions']
    require([g['type_id'] for g in records] == [g['type_id'] for g in canonical],
            'Complete current candidate inventory required for SAM coverage')
    for g, original in zip(records, canonical):
        require(all(g.get(k) == v for k, v in original.items() if k != 'methods'),
                'Current candidate Class/layout/source identity differs')
        require(len(g['methods']) == len(original['methods'])
                and all(all(m.get(k) == v for k, v in old.items())
                        for m, old in zip(g['methods'], original['methods'])),
                'Current candidate method identities differ')
    seen, facts = set(), []
    for table in qualification['tables']:
        member = table['member']
        if not member['interface'] or member['uid'] not in declarations:
            continue
        decl = declarations[member['uid']]
        require((decl['holder'], decl['name'], decl['descriptor'], decl['access'])
                == (member['class_id'], member['name'], member['descriptor'], member['access']),
                'Compiler-owned table must name the exact original SAM declaration')
        if not decl['access'] & 0x400:
            continue
        require(decl['access'] & 9 == 1 and table['array_target'] is None,
                'Public nonstatic abstract interface SAM required')
        rows = {r['receiver']: r for r in table['rows']}
        require(len(rows) == len(table['rows']), 'Unique complete compiler-owned receiver rows required')
        for g in records:
            sam = g['methods'][2]
            if member['class_id'] not in g['type']['ancestors'] or (sam['name'], sam['descriptor']) != (decl['name'], decl['descriptor']):
                continue
            require(rows.get(g['type_id']) == dict(receiver=g['type_id'], target=sam['id'], error=0),
                    'Compiler-owned SAM table must select the real generated normal entry')
            seen.add(g['type_id'])
            facts.append(dict(type_id=g['type_id'], target=sam['id'], original_declaration=member['uid'],
                              table=table['label'], invocation=table['invocation'],
                              origin='compiler-owned-original-declaration', original_Java_caller_claimed=False))
    return frozenset(seen), facts


_edits = [(e['before'], e['after']) for e in I.SOURCE_INVERSE['edits']]
_edits += [
    (J._guard, 'target=RESOLVER.target(g,decl,declarations)'),
    ("seen_sams=={g['type_id']for g in records}", "seen_sams|SOURCE_OWNED_SAMS=={g['type_id']for g in records}"),
    ("{g['type_id']for g in records}-seen_sams", "{g['type_id']for g in records}-seen_sams-SOURCE_OWNED_SAMS"),
]
_append, SOURCE_INVERSE = H.project(B.append_dispatch_rows, _edits, dict(header_index=I.header_index))


def append_dispatch_rows(edit, records, declarations, tables, proof, resolver, *, sources, namespace_ref, table_proof_ref):
    require(resolver.proof is proof, 'Exact original Class resolution proof required')
    qualified = T.qualify(sources, namespace_ref, table_proof_ref)
    owned, facts = coverage(records, declarations, qualified, namespace_ref)
    function = types.FunctionType(_append.__code__, dict(_append.__globals__, RESOLVER=resolver,
                                                       SOURCE_OWNED_SAMS=owned), _append.__name__, _append.__defaults__)
    changed = function(edit, records, declarations, tables, proof)
    return changed, dict(verified=True, namespace=namespace_ref, table_Source=table_proof_ref,
                          qualification=qualified, compiler_owned_SAM_types=sorted(owned),
                          compiler_owned_SAM_rows=facts, original_tables_not_pruned=True,
                          complete_projection_inverse=SOURCE_INVERSE,
                          physical_object_and_graph_admission_pending=True, full_game_ready=False)
