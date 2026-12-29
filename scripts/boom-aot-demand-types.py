"""Append generated x64 layouts, Class mirrors and canonical names after the physical root check."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import unpack
import shutil


spec = spec_from_file_location('demand_roots', Path(__file__).with_name('boom-aot-demand-roots.py'))
D = module_from_spec(spec)
spec.loader.exec_module(D)
B, Z, R, T = D.B, D.Z, D.R, D.T
ASM = B._load('normal-lambda-runtime-append-source')
CACHE = B._load('boom-aot-demand-cache')
LOADER = B._load('boom-aot-class-loading')
INDEX = B._load('jcls-indexed-name-source')
MODULES = B._load('dynamic-modules-source')
read, checked, require, write = B.read, B.checked, B.require, B.write
ROLES = (Z.GLOBALS, Z.ROWS, Z.CLASSES)


def fields(namespace):
    records = namespace['new_normal_additions']
    start = namespace['old_type_capacity']
    require(records and [r['type_id'] for r in records] == list(range(start, namespace['type_capacity']))
            and namespace['runtime_rows'] - namespace['old_runtime_rows'] == len(records),
            'Noncontiguous class or runtime row extension')
    items = [f for r in records for f in r['layout']['fields']]
    require([f['id'] for f in items] == list(range(namespace['old_field_capacity'], namespace['field_capacity'])),
            'Noncontiguous captured fields')
    for r in records:
        # Declaration order determines field IDs. Physical offsets follow the capture rule.
        R.CAP.PROFILE.member_layout(r)
    return items


def expected_imports(namespace):
    records = namespace['new_normal_additions']
    types = {f"boom_t{r['type_id']}" for r in records}
    layouts = {f"boom_layout{r['type_id']}" for r in records}
    maps = {f"boom_batch_field_record{f['id']}" for f in fields(namespace)}
    return {Z.GLOBALS: types | maps, Z.ROWS: types | layouts, Z.CLASSES: types}


def class_catalog(prefix, namespace):
    retained = namespace['all_normal_additions'] + namespace['all_slots'] + namespace['all_named_additions']
    records = prefix['generated'] + sorted(retained, key=lambda r: r['type_id'])
    start, end = prefix['original_ranges']['types'], namespace['type_capacity']
    require([r['type_id'] for r in records] == list(range(start, end)), 'Different retained Class identities')
    return dict(generated=records, appended_ranges=dict(types=[start, end]))


def append_classes(edit, summary, prefix, prior, namespace, modules):
    generate, inverse = INDEX.project(ASM.jcls_body)
    verifier = ASM.module('verify-batch-classes')

    def body(current):
        text, count = generate(summary, class_catalog(prefix, current), verifier)
        updated, proof = MODULES.class_pool(text, len(summary['class_literals']['modules']), modules)
        require(proof['module_capacity'] == modules, 'Module capacity changed')
        return updated, count

    before, old = body(prior)
    after, new = body(namespace)
    require(new == old + len(namespace['new_normal_additions']), 'Repeated generated Class name')
    edit.replace(before, after, 'Append Class identities, names and root storage')
    return dict(old_names=old, canonical_names=new, modules=modules, index_inverse=inverse)


def project(edit, role, namespace, names, summary, prefix, prior, modules):
    records = namespace['new_normal_additions']
    old, new = namespace['old_type_capacity'], namespace['type_capacity']
    details = {}
    if role == Z.GLOBALS:
        header = 'boom_runtime_type_map DWORD 052545950h,2,'
        edit.replace(header + f"{namespace['old_runtime_rows']},{old}\n",
                     header + f"{namespace['runtime_rows']},{new}\n", 'Runtime type map dimensions')
        type_label = 'boom_batch_type_descriptors LABEL QWORD\n'
        field_label = 'PUBLIC boom_batch_field_records\nboom_batch_field_records LABEL QWORD\n'
        slots = '.data?\nALIGN 8\nboom_batch_runtime_slots'
        before = edit.text
        require(before.count(type_label) == before.count(field_label) == before.count(slots) == 1
                and len(before.split(type_label)[1].split(field_label)[0].splitlines()) == old
                and len(before.split(field_label)[1].split(slots)[0].splitlines()) == namespace['old_field_capacity'],
                'Different original type or field pointer counts')
        pointers = ''.join(f" QWORD OFFSET boom_t{r['type_id']}\n" for r in records)
        edit.replace(field_label, pointers + field_label, 'Append type pointers')
        maps = ''.join(f" QWORD OFFSET boom_batch_field_record{f['id']}\n" for f in fields(namespace))
        if maps:
            edit.replace(slots, maps + slots, 'Append field pointers')
    elif role == Z.ROWS:
        extra = ''.join(f" QWORD OFFSET boom_layout{r['type_id']},OFFSET boom_t{r['type_id']}\n"
                        f" DWORD {r['type_id']},0\n QWORD {r['layout']['payload_bytes']}\n"
                        f" DWORD {r['layout']['reference_prefix']},0\n" for r in records)
        edit.replace('\n\nEND', extra + '\n\nEND', 'Append runtime layouts')
    else:
        require(role == Z.CLASSES, 'Unknown type directory')
        details = append_classes(edit, summary, prefix, prior, namespace, modules)
    edit.externs(names)
    return edit.plan(type_capacity=new, **details)


def verify_rows(header, rows, namespace):
    items = fields(namespace)
    observed = unpack('<4I', header.data('boom_runtime_type_map', 0, 16))
    require(observed == (0x52545950, 2, namespace['runtime_rows'], namespace['type_capacity']),
            'Wrong runtime map dimensions')
    pointers = [('boom_runtime_type_map', 16, 'boom_batch_runtime_rows')]
    pointers.extend(('boom_batch_field_records', f['id'] * 8, f"boom_batch_field_record{f['id']}") for f in items)
    links = []
    label = 'boom_batch_runtime_rows'
    for index, row in enumerate(namespace['new_normal_additions'], namespace['old_runtime_rows']):
        cid, layout = row['type_id'], row['layout']
        pos = 40 * index
        pointers.append(('boom_batch_type_descriptors', cid * 8, f'boom_t{cid}'))
        require(unpack('<2IQ2I', rows.data(label, pos + 16, 24)) ==
                (cid, 0, layout['payload_bytes'], layout['reference_prefix'], 0), 'Wrong runtime row layout')
        links.extend([(label, pos, f'boom_layout{cid}'), (label, pos + 8, f'boom_t{cid}')])
    header.pointers(pointers)
    rows.pointers(links)
    return dict(fields=len(items), types=len(links) // 2, verified_pointers=len(pointers) + len(links))


def verify_mirrors(unit, namespace):
    actual = LOADER.mirrors(unit, namespace['old_type_capacity'], namespace['type_capacity'])
    for record in namespace['new_normal_additions']:
        cid = record['type_id']
        mirror = record['class_mirror']
        require(mirror['type_id'] == cid and actual[cid] == dict(present=True, **{
            k: v for k, v in mirror.items() if k != 'type_id'}), 'Different generated Class mirror')
    return actual


def prepare(folder, roots_ref):
    roots = read(roots_ref)
    old = read(roots['previous_namespace'])
    ns = D.restore(old, read(roots['namespace_delta']))
    actual = read(roots['observation'])
    build = read(actual['actual_build'])
    audit = read(build['callback_audit'])
    metadata = read(audit['metadata'])
    record = read(metadata['source'])
    proposal = read(roots['proposal'])
    factory = read(proposal['factory'])
    storage = read(read(factory['initializers'])['storage'])
    previous = read(roots['guard_plan'])
    group = factory['group']
    ml = proposal['assembler']
    require(all(row['verified'] for row in (roots, previous, actual, build, audit, metadata, record, proposal, factory))
            and not any(row[k] for row in (roots, proposal, factory) for k in B.FLAGS)
            and not roots['runtime_metadata_installed'] and audit['namespace'] == roots['previous_namespace']
            and build['EXE'] == proposal['previous_image'] and ml == record['assembler']
            and ns['old_type_capacity'] == roots['mirror_capacity_applied'] == old['type_capacity']
            and ns['old_field_capacity'] == old['field_capacity'] and ns['old_runtime_rows'] == old['runtime_rows'],
            'Different original type namespace')
    D.exact_group(group, proposal, ns)
    if shutil.disk_usage(folder.parent).free < (2 << 30) + (32 << 20):
        return dict(deferred='disk_space', required_bytes=(2 << 30) + (32 << 20), **B.FLAGS)
    summary = read(read(read(build['translation'])['inventory'])['batch'])
    R.localize(summary)
    prefix = read(old['base_prefix'])
    modules = read(record['model'])['current_Module_capacity_retained']
    sources = {u['role']: u for u in record['units']}
    owners = {u['role']: u for u in metadata['units']}
    wanted = expected_imports(ns)
    changes, pairs = [], {}
    folder.mkdir()
    for role in ROLES:
        owner, source = owners[role], sources[role]
        require(owner['complete_COFF_equal'] and build['objects'].count(owner['object']) == 1
                and role not in record['guard_inputs'] and previous['objects'].count(owner['object']) == 1
                and owner['projected_sha256'] == source['projected_digest']['sha256']
                and all(proposal['symbol_owners'][name] == group['units'][0]['object'] for name in wanted[role]),
                'Different owner of ' + role)
        data = Z.materialize(source)
        edit = ASM.Edit(dict(role=role, object=owner['object'], assembly=dict(digest=source['projected_digest'])),
                        original=data)
        plan = project(edit, role, ns, wanted[role], summary, prefix, old, modules)
        text = plan.pop('text')
        updated = text.encode('utf8')
        R.verify_unchanged_procedures(data, updated)
        plan.pop('original_assembly')
        plan.update(R.retain_delta(folder, role, source['original_assembly'], source['delta'], edit.original, text))
        require(Z.materialize(plan) == updated and plan['exact_complete_source_inverse'], 'Changed type recipe')
        unit = CACHE.streamed(Z, folder, ml, role, updated, owner['object'], reserve_bytes=2 << 30)
        if 'deferred' in unit:
            return unit
        require(not unit['add_exports'] and not unit['removed_imports'] and unit['add_imports'] == sorted(wanted[role]),
                'Unexpected runtime references in ' + role)
        pairs[role] = unit
        changes.append(plan)
        print('paired type directory', role, len(unit['add_imports']), flush=True)
    rows = verify_rows(T.Object(checked(pairs[Z.GLOBALS]['object']).read_bytes()),
                       T.Object(checked(pairs[Z.ROWS]['object']).read_bytes()), ns)
    mirrors = verify_mirrors(pairs[Z.CLASSES], ns)
    before = audit['root_scope']
    detail = roots['roots']['plan']['detail']
    spans = [tuple(row) for row in detail['selected_spans']]
    entry = roots['roots']['unit']
    loaders = before['Class_module_loader_cells'] - ns['old_type_capacity'] - modules

    def obj(unit):
        require(unit['complete_COFF_equal'] and previous['objects'].count(unit['object']) == 1, 'Different root owner')
        return T.Object(checked(unit['object']).read_bytes())

    counters = T.ROOTS.verify(obj(entry), obj(storage['unit']), T.Object(checked(pairs[Z.CLASSES]['object']).read_bytes()),
                              spans, static_cells=proposal['static']['roots_after'], type_capacity=ns['type_capacity'],
                              loader_cells=loaders, module_cells=modules)
    prior = roots['counters']
    require(counters == dict(prior, boom_java_class_root_count=prior['boom_java_class_root_count'] + len(mirrors)),
            'Expected exactly one Class root per generated type')
    units = list(pairs.values())
    plan = R.INC.GUARDS.compose(previous, units, required_roles=set(ROLES), additions=[])
    plan.pop('selection')
    require(plan['sites'] == previous['sites'] and len(plan['objects']) == len(previous['objects']),
            'Type updates changed the guard plan')
    return write(folder / 'verification.json', dict(verified=True, roots=roots_ref, units=units, sources=changes,
                 rows=rows, mirrors=mirrors, counters=counters, mirror_capacity_applied=ns['type_capacity'],
                 guards=write(folder / 'guards.json', dict(plan, verified=True)), runtime_metadata_installed=False,
                 **B.FLAGS))
