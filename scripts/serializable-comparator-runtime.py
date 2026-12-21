"""Project one verified serializable Comparator onto an existing assembly runtime.

The ordinary projector assumes three methods and one direct interface. Keep the
retained records unchanged and make the two differences explicit for this class.
None of the plans produced here grants link or execution admission.
"""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import zipfile


def load(name):
    spec = importlib.util.spec_from_file_location('comparator_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load('serializable-comparator-source')
R = load('normal-lambda-retained-runtime-source')
J = load('normal-lambda-inherited-dispatch-source')
M = R.MIXED
B, BASE, require = M.STATIC.B, M.STATIC.BASE, S.require


def verify_methods(record, start):
    methods = record['methods']
    require(len(methods) == len(S.METHODS), 'Expected four comparator methods')
    # Stack-walk records carry just the method rows. Full records also bind the capture.
    descriptor = methods[1]['descriptor']
    if 'contract' in record:
        S.check_contract(record['contract'])
        require(record['contract']['factory_descriptor'] == descriptor, 'Factory capture differs from contract')
    declarations = S.declarations(descriptor)
    require([(m['access'], m['name'], m['descriptor']) for m in methods] == declarations
            and [m['id'] for m in methods] == list(range(start, start + len(declarations)))
            and all(m['class_id'] == record['type_id'] for m in methods),
            'Contiguous comparator constructor, factory, compare and private writeReplace required')


def validator(sources, prior, selection, stop):
    """Rebuild the record from the locked host mirror, method bodies and CP sites."""
    index = sources.summary['class_literals']['index']
    host = stop['caller']['original']['ClassID']
    with zipfile.ZipFile(B.checked(index)) as archive:
        mirror, = [row for line in archive.open('types.jsonl') if (row := json.loads(line))['type_id'] == host]
    frontier = tuple(prior[k] for k in ('type_capacity', 'method_capacity', 'field_capacity'))

    def validate(record, blob, cid, uid, fid):
        require((cid, uid, fid) == frontier, 'Only the original single-site frontier is qualified')
        verify_methods(record, uid)
        expected, canonical = S.record(sources, selection, stop, prior, mirror, record['class_file']['path'])
        require(record == expected and blob == canonical == B.checked(record['class_file']).read_bytes(),
                'Comparator source or captured field layout differs')
        return S.C.I.Source(blob)
    return validate


# Use the existing, reversible projections. The three-method producers remain
# independently replayable. Every changed increment is guarded by verify_methods.
_write, NAMESPACE_INVERSE = J.H.project(B.namespace, [
    ('uid+=3;', "uid+=len(g['methods']);"),
    ('new_ordinary_methods=3*len(records)', "new_ordinary_methods=sum(len(g['methods'])for g in records)"),
], {})
_project, RUNTIME_INVERSE = J.H.project(B.project_units, [
    ('uid+=3;', "uid+=len(g['methods']);"),
], dict(append_normal_fields=BASE.append_normal_fields, append_constructor_sites=BASE.append_constructor_sites))
_lineage, LINEAGE_INVERSE = J.H.project(M.validate_lineage, [
    ('+ 3 * len(new)', "+ sum(len(item['methods']) for item in new)"),
], {})


def validate_lineage(prefix, prior, namespace):
    records = namespace['new_normal_additions']
    require(len(records) == namespace['new_ordinary_classes'] == 1
            and namespace['new_ordinary_methods'] == len(S.METHODS)
            and namespace['new_capture_fields'] == namespace['new_reference_fields'] == 1
            and namespace['new_scalar_fields'] == 0, 'Expected one serializable Comparator')
    S.check_contract(records[0]['contract'])
    verify_methods(records[0], prior['method_capacity'])
    return _lineage(prefix, prior, namespace)


def pinned(ref, value):
    require(json.loads(B.checked(ref).read_bytes()) == value, 'Complete retained Source required')


def namespace(parent_ref, parent, prior_ref, prior, prefix, item, root_storage, *, sources, selection, stop):
    """Reserve one extra method for writeReplace without changing an old ID."""
    require(sources.base == prefix['base'], 'Original comparator source domain required')
    validate = validator(sources, prior, selection, stop)
    writer = M.clone(_write, checked_json=pinned)
    view = SimpleNamespace(BASE=SimpleNamespace(_namespace=writer), validator=lambda _: validate)
    create = M.clone(M.AFTER.namespace, S=view)
    result = create(parent_ref, parent, prior_ref, prior, prior['base_prefix'], prefix, [item], root_storage)
    validate_lineage(prefix, prior, result)
    return result


def ancestors(resolver, record):
    """Accept exactly the original empty bootstrap marker in the extra slot."""
    plan = record['contract']
    S.check_contract(plan)
    obj, interface = record['object_constructor']['class_id'], plan['interface']['class_id']
    marker = plan['marker_interface']['class_id']
    for key in ('interface', 'marker_interface'):
        member = plan[key]
        cid = member['class_id']
        typ, raw = resolver.types[cid], resolver.raw[cid]
        require(typ['id'] == cid and typ['kind'] == 2 and typ['defining_loader'] == 'bootstrap'
                and typ['name'] == member['name'] == raw.name and typ['source_sha256'] == member['source_sha256']
                and typ['ancestors'] == [obj] and raw.access & 0x200 and not raw.interfaces,
                'Only original direct bootstrap interfaces are supported')
    require(len({obj, interface, marker}) == 3 and not resolver.raw[marker].methods
            and resolver.types[obj]['name'] == 'java/lang/Object', 'Unexpected comparator hierarchy')
    return sorted([obj, interface, marker])


def object_equals(record, declaration):
    # Comparator redeclares equals as abstract. Object supplies its implementation.
    return (declaration['holder'] == record['contract']['interface']['class_id']
            and declaration['access'] == 0x401 and declaration['name'] == 'equals'
            and declaration['descriptor'] == '(Ljava/lang/Object;)Z')


class Resolution(J.Resolution):
    def _check_abstract(self, record, declaration, target, selected):
        """Validate the Object.equals proof carried by a serializable comparator."""
        member = record['contract']['object_equals']
        require(object_equals(record, declaration)
                and target['holder'] == record['object_constructor']['class_id']
                and target['UID'] == member['method'] and target['access'] == 1
                and target['Code_SHA256'] and target['Code_SHA256'] == member['code_sha256'],
                'Comparator.equals must reach the original concrete Object.equals')

    def target(self, g, decl, declarations):
        chain = ancestors(self, g)
        require(g['type']['ancestors'] == chain, 'Comparator ancestor set changed')
        # Serializable declares no methods or superinterfaces. Remove it only
        # from method lookup, keeping the full identity for casts and metadata.
        marker = g['contract']['marker_interface']['class_id']
        lookup = dict(g, type=dict(g['type'], ancestors=[cid for cid in chain if cid != marker]))
        return super().target(lookup, decl, declarations)


_edits = [(row['before'], row['after']) for row in J.I.SOURCE_INVERSE['edits']]
_edits.extend([(J._guard, 'target=RESOLVER.target(g,decl,declarations)'),
               ("elif not decl['access']&(8|2|0x400):",
                "elif not decl['access']&(8|2|0x400) or object_equals(g,decl):")])
_append, DISPATCH_INVERSE = J.H.project(J.I.B.append_dispatch_rows, _edits,
                                        dict(header_index=J.I.header_index, object_equals=object_equals))


def append_dispatch_rows(edit, records, declarations, tables, proof, resolver):
    require(len(records) == 1 and resolver.proof is proof, 'One qualified comparator and exact declaration proof')
    record = records[0]
    verify_methods(record, record['methods'][0]['id'])
    require(record['type']['ancestors'] == ancestors(resolver, record), 'Missing or unexpected comparator ancestor')
    for uid, row in declarations.items():
        original = resolver.methods.get(uid)
        require(original is not None and all(row[k] == original[k] for k in ('UID', 'name', 'descriptor', 'holder', 'access')),
                'Dispatch declaration differs from the original Class')
    return M.clone(_append, RESOLVER=resolver)(edit, records, declarations, tables, proof)


def project_units(summary, prefix, prior, proposed, class_blob, current_units, proof, *, sources, selection, stop,
                  progress=None):
    """Rebuild all runtime roles from their actual parents. No mutable shared module state."""
    validate = validator(sources, prior, selection, stop)
    resolver = Resolution(proof, summary['runtime_metadata']['index'], selection)
    require(proof['original_runtime_type_index'] == resolver.type_index, 'Original type index differs')
    for row in proof['original_classes']:
        require(row['class_file']['digest']['sha256'] == row['origin']['sha256']
                == resolver.types[row['type_id']]['source_sha256'], 'Original dispatch Class digest differs')

    def domain(sources, prefix, prior):
        require(sources.base == prefix['base'], 'Current comparator source domain required')
        pinned(prior['base_prefix'], prefix)
        return M.ledger(prefix, prior)

    def rows(edit, records, declarations, tables, normal):
        return append_dispatch_rows(edit, records, declarations, tables, normal, resolver)

    def provider(authority, *, sources):
        require(authority == summary['class_literals']['index'], 'Original class literal index changed')
        return validate

    def check(sources, records, prior, *, class_blobs):
        require(len(records) == len(class_blobs) == 1, 'Only one comparator record is supported')
        validate(records[0], class_blobs[0], prior['type_capacity'], prior['method_capacity'], prior['field_capacity'])

    static = SimpleNamespace(P=SimpleNamespace(checked_layout=R.RETAINED.checked_layout), B=B,
                             BASE=SimpleNamespace(project_units=_project))
    produce = M.clone(R._producer(), STATIC=static, _source_domain=domain, validator=provider,
                      validate_lineage=validate_lineage, _validate_records=check,
                      rule_counts=lambda records: {S.RULE: len(records)})
    plans, model = produce(summary, prefix, prior, proposed, [class_blob], current_units, proof, sources=sources,
                           raw_reader=S.C.I, progress=progress, dispatch_rows=rows)
    return plans, dict(model, inherited_cases=resolver.cases, comparator_inverses=[
        NAMESPACE_INVERSE, LINEAGE_INVERSE, RUNTIME_INVERSE, DISPATCH_INVERSE])
