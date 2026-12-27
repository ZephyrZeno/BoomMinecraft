"""Select and extend original dispatch tables for generated callback classes."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


OWNERS = _load('normal-lambda-dispatch-owners')
LINK = _load('original-callback-linked')
require = LINK.require


def required_tables(records, selection, resolver):
    """Derive receiver sets from the original hierarchy, including inherited calls."""
    receivers = [r['type_id'] for r in records]
    require(receivers and receivers == sorted(set(receivers)), 'Expected distinct ordered callback types')
    by_holder = {}
    signatures = {}
    for record in records:
        cid, contract = record['type_id'], record['contract']
        interface = contract['interface']['class_id']
        obj = record['object_constructor']['class_id']
        parents = sorted({obj, interface, *resolver.types[interface]['ancestors']})
        require(record['type']['ancestors'] == parents and cid not in parents,
                'Different original callback hierarchy')
        for holder in parents:
            by_holder.setdefault(holder, []).append(cid)
        proof = resolver.proof['per_record'][str(cid)]
        signature = contract['sam_name'], contract['sam_descriptor']
        bridge = record['methods'][2]
        require(proof['interface_type_id'] == interface and bridge['class_id'] == cid
                and (bridge['name'], bridge['descriptor']) == signature, 'Callback bridge changed')
        decls = proof['SAM_original_declarations']
        require(proof['SAM_original_UID'] in {d['UID'] for d in decls}, 'Missing callback declaration')
        for decl in decls:
            uid = decl['UID']
            source = resolver.methods.get(uid)
            require(source and source['holder'] in parents and source['holder'] != obj
                    and source['access'] & 0x40a == 0x400
                    and all(source[k] == decl[k] for k in ('UID', 'holder', 'name', 'descriptor', 'access'))
                    and (source['name'], source['descriptor']) == signature,
                    'Different original interface method')
            signatures[uid] = signature

    expected = {}
    seen = set()
    for key, table in selection['selected_dispatch_tables'].items():
        uid = table['resolved_method']
        method = resolver.methods.get(uid)
        if not method or method['holder'] not in by_holder or method['access'] & 0xa:
            continue
        tid = table['id']
        require(type(tid) is int and tid >= 0 and key == str(tid) and method['UID'] == uid,
                'Different selected table identity')
        if uid in signatures:
            require(table['interface'], 'Invalid callback dispatch kind')
            seen.add(uid)
        expected[tid] = by_holder[method['holder']].copy()
    require(seen == signatures.keys(), 'Missing selected callback interface table')
    return dict(sorted(expected.items()))


def project(sources, records, selection, edits, resolver, *, read_class=None):
    """Append to the owning assemblies and bind each new row to its verified entry."""
    require(not resolver.cases and resolver.selection is selection, 'Expected a fresh resolver for this selection')
    expected = required_tables(records, selection, resolver)
    tables = [selection['selected_dispatch_tables'][str(tid)] for tid in expected]
    before = '\n'.join(edit.text for edit in edits.values())
    groups = OWNERS.append(edits, records, resolver.methods, tables, resolver.proof, resolver)
    changes = [row for rows in groups.values() for row in rows]
    actual = {row['id']: row['appended_receiver_types'] for row in changes}
    require(len(actual) == len(changes) and actual == expected, 'Incomplete callback receiver coverage')
    after = '\n'.join(edit.text for edit in edits.values())
    review = LINK.project(sources, records, resolver.proof, selection, changes, resolver.cases, before, after,
                          read_class=read_class)
    require({table['id'] for table in review['tables']} == expected.keys(),
            'Projected callback tables do not match selection')
    return groups, review
