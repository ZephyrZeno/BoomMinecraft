"""Compose typed static and own-private REF5 Lambdas over a named-Class ledger.

The existing Source rules, Class writers, independent validators and assembly
lowerers remain authoritative. Callers supply the current original Sources,
complete prefix/namespace, selected Code and available symbols. A symbol may
belong to independently qualified proposed Code; it never proves a live graph.
No function writes files, assembles, links, installs metadata or executes Java.
"""
from pathlib import Path
import copy
import importlib.util
import json
import re
import types
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(
        'mixed_after_named_' + name.replace('-', '_'), ROOT / 'scripts' / (name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


AFTER = load('normal-lambda-after-named-runtime-source')
STATIC = AFTER.S
PRIVATE = load('normal-lambda-private-instance-cohort-runtime-source')
PRIVATE_ASM = load('normal-lambda-private-instance-cohort-assembly')
C, A, require = STATIC.C, AFTER.A, AFTER.require
ledger = AFTER.ledger
LEDGER_INVERSE = AFTER.LEDGER_INVERSE


def clone(function, **bindings):
    """Rebind one function without changing the published function's globals."""
    result = types.FunctionType(function.__code__, dict(function.__globals__, **bindings),
                                function.__name__, function.__defaults__, function.__closure__)
    result.__kwdefaults__ = copy.copy(function.__kwdefaults__)
    result.__annotations__ = dict(function.__annotations__)
    return result


def private_module(module, **bindings):
    """Copy owned function scopes; imported modules are never patched in place."""
    result = types.ModuleType(module.__name__ + '_mixed_private')
    result.__dict__.update(module.__dict__)
    result.__dict__.update(bindings)
    for name, value in module.__dict__.items():
        if name in bindings:
            continue
        if isinstance(value, types.FunctionType) and value.__globals__ is module.__dict__:
            projected = types.FunctionType(value.__code__, result.__dict__, value.__name__,
                                           value.__defaults__, value.__closure__)
            projected.__kwdefaults__ = copy.copy(value.__kwdefaults__)
            projected.__annotations__ = dict(value.__annotations__)
            result.__dict__[name] = projected
    return result


def _private_domain(plan):
    if plan.get('rule') != PRIVATE.F.RULE:
        return False
    try:
        impl, member, host = plan['implementation'], plan['implementation_member'], plan['host']
        access, invocation = plan['private_access'], plan['invocation']
        lookup = access['lookup_host']
        return (impl['reference_kind'] == 5 and impl['interface'] is False
                and member['access'] & 7 == 2 and not member['access'] & (8 | 0x100 | 0x400)
                and member['class_id'] == host['class_id'] == lookup['id']
                and host['name'] == member['owner'] == impl['owner'] == lookup['name']
                and host['origin'] == lookup['origin'] == access['declaring_Class']
                and member['class_sha256'] == host['origin']['sha256']
                and member['loader'] == host['origin']['loader']
                and member['source_id'] == host['origin']['source_id']
                and all(member[k] == impl[k] for k in ('name', 'descriptor'))
                and not host['origin'].get('generated') and not lookup['access'] & 0x200
                and re.fullmatch('[0-9a-f]{64}', member.get('code_sha256') or '') is not None
                and access['target_method'] == member['method']
                and access['hidden_nestmate'] is True and access['STRONG'] is True
                and access['raw_NestHost_invented'] is False
                and access['private_method_non_overridable'] is True
                and access['handle_normalization_required'] is False
                and 'normalized_invocation_kind' not in plan
                and invocation['reference_kind'] == 5 and invocation['opcode'] == 182
                and invocation['exact_original_normal_member_entry_required'] is True
                and invocation['virtual_override_selection_required'] is False
                and invocation['declaring_owner_initialization_requested'] is False
                and invocation['direct_declared_Java_body_required'] is False
                and all(C.reference(t) for t in plan['captures'] + plan['sam_arguments']
                        + plan['instantiated_arguments'] + plan['implementation_arguments'])
                and plan['ordinary_target']['CallerSensitive'] is False
                and plan['ordinary_target']['signature_polymorphic'] is False)
    except (KeyError, TypeError, AttributeError):
        return False


def domain(plan):
    """Recognize explicit existing rules, never infer eligibility from a name."""
    if not isinstance(plan, dict):
        return False
    if _private_domain(plan):
        return True
    try:
        return (plan.get('rule') != PRIVATE.F.RULE
                and 'private_access' not in plan and 'normalized_invocation_kind' not in plan
                and STATIC.F.domain(plan) and plan['implementation']['reference_kind'] == 6)
    except (KeyError, TypeError, AttributeError):
        return False


def _runtime(plan):
    require(domain(plan), 'Exact typed-static or original own-private REF5 rule required')
    return PRIVATE if plan['rule'] == PRIVATE.F.RULE else STATIC


def site(sources, host, constant):
    """Select only from the actual original bootstrap and implementation handle."""
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp)
            and raw.cp[constant] is not None and raw.cp[constant][0] == 18,
            'Original InvokeDynamic constant required')
    bootstrap, _ = raw.cp[constant][1]
    handle, arguments = raw.bootstraps[bootstrap]
    require(raw.cp[handle] is not None and raw.cp[handle][0] == 15,
            'Original bootstrap MethodHandle required')
    bsm = C.handle(raw, handle)
    require((bsm['reference_kind'], bsm['owner'], bsm['name'], bsm['descriptor'], bsm['interface'])
            == (6, C.BOOTSTRAP, 'metafactory', C.DESCRIPTOR, False),
            'Exact standard metafactory required')
    require(len(arguments) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] is not None for i in arguments)
            and tuple(raw.cp[i][0] for i in arguments) == (16, 15, 16),
            'Original MethodType/Handle/MethodType constants required')
    implementation = C.handle(raw, arguments[1])
    kind = implementation['reference_kind']
    require(kind in (5, 6), 'Only typed-static REF6 and own-private REF5 factories belong to this profile')
    runtime = PRIVATE if kind == 5 else STATIC
    plan = runtime.F.site(sources, host, constant)
    require(_runtime(plan) is runtime, 'Original source rule cannot be downgraded or reclassified')
    return plan


def verify_contract(sources, plan):
    runtime = _runtime(plan)
    require(site(sources, sources.classes[plan['host']['class_id']], plan['constant']) == plan,
            'Complete original Class/Code/CP/access/module/loader contract differs')
    runtime.F.verify_contract(sources, plan)
    return True


def instructions(plan):
    return _runtime(plan).F.instructions(plan)


def instruction_origin(plan):
    return _runtime(plan).F.instruction_origin(plan)


def capture_layout(plan):
    if _runtime(plan) is STATIC:
        return STATIC.F.capture_layout(plan)
    fields = [dict(index=i, name='c' + str(i), descriptor=t, offset=8 * i,
                   reference=True, storage_bytes=8) for i, t in enumerate(plan['captures'])]
    return dict(abi=2, payload_bytes=8 * len(fields), reference_prefix=len(fields), fields=fields)


def generated_class(plan):
    return _runtime(plan).F.generated_class(plan)


def semantics(blob, plan, record=None):
    return _runtime(plan).semantics(blob, plan, record)


def record_semantics(record, blob):
    return _runtime(record['contract']).record_semantics(record, blob)


def _source_domain(sources, prefix, prior):
    require(sources.base == prefix['base'], 'Exact original Source domain required')
    STATIC.B.checked_prefix(prior['base_prefix'], prefix)
    return ledger(prefix, prior)


def _mirrors(sources, hosts, supplied):
    actual = {}
    with zipfile.ZipFile(C.S.checked(sources.summary['class_literals']['index'])) as archive:
        with archive.open('types.jsonl') as rows:
            for line in rows:
                row = json.loads(line)
                cid = row['type_id']
                if cid in hosts:
                    require(type(cid) is int and cid not in actual, 'Ambiguous original host mirror')
                    actual[cid] = row
    require(set(actual) == hosts and all(supplied.get(cid) == actual[cid] for cid in hosts),
            'Every host mirror must equal its locked original loader/module row')
    return actual


def selected_member(member, selection, available_symbols=None):
    """Qualify original entry/body Source; supplied symbols may be proposed Code."""
    uid = member['method']
    expected = dict(class_id=member['class_id'], name=member['name'], descriptor=member['descriptor'],
                    code_sha256=member['code_sha256'], source_sha256=member['class_sha256'])
    entry = 'boom_m' + str(uid)
    functions = selection['selected_function_sha256']
    require(selection['selected_methods'].get(str(uid)) == expected and member['code_sha256']
            and all(re.fullmatch('[0-9a-f]{64}', functions.get(name, ''))
                    for name in (entry, entry + '_body')),
            'Exact selected original normal entry and Code body required')
    if available_symbols is not None:
        require(isinstance(available_symbols, set) and entry in available_symbols,
                'Original entry needs an explicit available Source-owned symbol')
    return dict(original_member=copy.deepcopy(member), selected=expected,
                entry_sha256=functions[entry], body_sha256=functions[entry + '_body'],
                symbol_scope='supplied current or independently qualified proposed Code',
                actual_graph_admitted=False)


def selected_initializer(member, selection):
    """A selected <clinit> has a class thunk and Code body, even without a public Java entry."""
    cid, uid = member['class_id'], member['method']
    owners = [s for s in selection['selected_classes'] if s['class_id'] == cid]
    expected = dict(class_id=cid, name='<clinit>', descriptor='()V', code_sha256=member['code_sha256'],
                    source_sha256=member['class_sha256'])
    require(len(owners) == 1 and not owners[0]['diagnostic'] and owners[0]['name'] == member['owner']
            and owners[0]['source_sha256'] == member['class_sha256']
            and owners[0]['initializer'] == dict(method=uid, code_sha256=member['code_sha256'], assembly_emitted=True)
            and member['name'] == '<clinit>' and member['descriptor'] == '()V' and member['access'] & 0x508 == 8
            and member['code_sha256'] and selection['selected_methods'].get(str(uid)) == expected,
            'Different or unavailable interface initializer')
    thunk, body = f'boom_batch_initialize_{cid}', f'boom_m{uid}_body'
    functions = selection['selected_function_sha256']
    require(all(re.fullmatch('[0-9a-f]{64}', functions.get(key, ''))
                and key not in selection['unprovided_diagnostic_symbols'] for key in (thunk, body)),
            'Missing selected interface initializer thunk or body')
    return dict(original_member=copy.deepcopy(member), selected=expected, initializer_thunk=thunk,
                thunk_sha256=functions[thunk], body_sha256=functions[body], actual_graph_admitted=False)


def selected_callers(sources, plan, selection):
    verify_contract(sources, plan)
    host = sources.classes[plan['host']['class_id']]
    result = []
    for row in instructions(plan):
        member = C.source_member(sources, host, row['name'], row['descriptor'])
        require(member['method'] == row['method'] and member['code_sha256'] == row['code_sha256'],
                'Every original factory occurrence must retain its exact method/Code')
        if member['name'] == '<clinit>' and plan.get('host_initializer') == member and C.reference(plan['sam_result']):
            selected = selected_initializer(member, selection)
        else:
            selected = selected_member(member, selection)
        result.append(dict(source_instruction=row, selected_original=selected))
    return result


def preflight(sources, namespace, selection, requests, host_mirrors, *, prefix):
    """Check the entire cohort before any Class writer or identity projection."""
    occupied = _source_domain(sources, prefix, namespace)
    require(isinstance(requests, (list, tuple)) and requests, 'Explicit nonempty factory requests required')
    contracts = []
    for request in requests:
        require(isinstance(request, (list, tuple)) and len(request) == 2,
                'Original Class/constant coordinates required')
        host, constant = request
        require(type(host) is int and 0 <= host < len(sources.classes)
                and type(constant) is int and constant > 0, 'Original integer Class/constant coordinates required')
        contracts.append(site(sources, sources.classes[host], constant))
    contracts.sort(key=lambda p: (p['host']['class_id'], p['constant']))
    labels = {p['binding_label'] for p in contracts}
    require(len(labels) == len(contracts) and not labels.intersection(occupied['factory_bindings']),
            'No duplicate or retained original factory binding')
    names = {g['raw_class_name'] for g in namespace.get('all_named_additions', [])}
    require(not any(p['generated_name'] in names for p in contracts), 'Generated nominal name collides with a named Class')
    mirrors = _mirrors(sources, {p['host']['class_id'] for p in contracts}, host_mirrors)
    obj = sources.lookup('bootstrap', 'java/lang/Object')
    require(obj is not None, 'Original Object constructor required')
    constructor = C.source_member(sources, obj, '<init>', '()V')
    targets, callers = [], []
    for plan in contracts:
        verify_contract(sources, plan)
        bootstrap = [r for r in selection['selected_classes']
                     if r['class_id'] == plan['bootstrap_member']['class_id']]
        require(len(bootstrap) == 1 and bootstrap[0]['diagnostic'] is None,
                'Original bootstrap Class must have normal initialization eligibility')
        targets.append(dict(binding=plan['binding_label'], original_targets=[
            selected_member(constructor, selection), selected_member(plan['implementation_member'], selection)]))
        callers.append(dict(binding=plan['binding_label'], instructions=selected_callers(sources, plan, selection)))
    return dict(contracts=contracts, host_mirrors=mirrors, retained_occupancy=occupied,
                original_targets=targets, selected_callers=callers,
                namespace_mutated=False, identities_projected=False, Classfiles_generated=False)


def validator(authority, *, sources):
    def validate(record, blob, cid, uid, fid):
        verify_contract(sources, record['contract'])
        return _runtime(record['contract']).normal_record(
            record, blob, cid, uid, fid, mirror_authority=authority)
    return validate


def normal_record(record, blob, cid, uid, fid, *, mirror_authority, sources):
    return validator(mirror_authority, sources=sources)(record, blob, cid, uid, fid)


def record(sources, contract, *, type_id, method_id, field_id, class_file, host_mirror):
    host = contract['host']['class_id']
    original = _mirrors(sources, {host}, {host: host_mirror})
    return _record_from_mirror(sources, contract, type_id=type_id, method_id=method_id,
                               field_id=field_id, class_file=class_file, host_mirror=original[host])


def _record_from_mirror(sources, contract, *, type_id, method_id, field_id, class_file, host_mirror):
    """Use the canonical row read for this host by preflight or a single-record lookup."""
    verify_contract(sources, contract)
    result, blob = _runtime(contract).record(sources, contract, type_id=type_id, method_id=method_id,
                                            field_id=field_id, class_file=class_file, host_mirror=host_mirror)
    normal_record(result, blob, type_id, method_id, field_id,
                  mirror_authority=sources.summary['class_literals']['index'], sources=sources)
    return result, blob


def propose(sources, namespace, selection, requests, host_mirrors, class_path, *, prefix):
    """Project explicit caller-owned tail IDs and Class bytes, without writes."""
    authority = copy.deepcopy(sources.summary['class_literals']['index'])
    proof = preflight(sources, namespace, selection, requests, host_mirrors, prefix=prefix)
    cid, uid, fid = (namespace[k] for k in ('type_capacity', 'method_capacity', 'field_capacity'))
    records, blobs, targets = [], {}, []
    validate = validator(authority, sources=sources)
    for plan, target in zip(proof['contracts'], proof['original_targets']):
        mirror = proof['host_mirrors'][plan['host']['class_id']]
        g, blob = _record_from_mirror(sources, plan, type_id=cid, method_id=uid, field_id=fid,
                                      class_file=Path(class_path(cid, plan)), host_mirror=mirror)
        validate(g, blob, cid, uid, fid)
        records.append(g); blobs[cid] = blob; targets.append(dict(target, type_id=cid))
        cid += 1; uid += 3; fid += len(g['layout']['fields'])
    require(authority == sources.summary['class_literals']['index'], 'Host mirror index changed during projection')
    C.S.checked(authority)
    return dict(records=records, class_bytes=blobs, original_targets=targets,
                selected_callers=proof['selected_callers'], retained_occupancy=proof['retained_occupancy'],
                proposed_capacities=dict(type_capacity=cid, method_capacity=uid, field_capacity=fid),
                namespace_mutated=False, original_Code_modified=False, actual_graph_admitted=False, full_game_ready=False)


def validate_lineage(prefix, prior, namespace):
    """Preserve every historical record and the complete named/ordinary/HCD join."""
    ledger(prefix, prior)
    require(namespace.get('all_named_additions') == prior.get('all_named_additions', [])
            and not namespace.get('named_additions')
            and namespace['all_slots'] == prior['all_slots'] and namespace['templates'] == prior['templates']
            and namespace['definition_capacity'] == prior['definition_capacity']
            and namespace['definition_type_base'] == prior['definition_type_base']
            and not namespace['slots'], 'Whole named and hidden ledgers must remain exact')
    old = prior.get('all_normal_additions', [])
    new = namespace['new_normal_additions']
    require(new and namespace['all_normal_additions'] == old + new
            and namespace['normal_additions'] == namespace['all_normal_additions']
            and namespace['total_definition_root_cells'] == prior['total_definition_root_cells'],
            'Whole retained ordinary ledger and definition roots must remain exact')
    for key in ('type_capacity', 'method_capacity', 'field_capacity'):
        require(namespace['old_' + key] == prior[key], 'Exact current mixed namespace frontier required')
    require(namespace['type_capacity'] == prior['type_capacity'] + len(new)
            and namespace['method_capacity'] == prior['method_capacity'] + 3 * len(new)
            and namespace['field_capacity'] == prior['field_capacity'] + sum(len(g['layout']['fields']) for g in new)
            and namespace['old_runtime_rows'] == prior['runtime_rows']
            and namespace['runtime_rows'] == prior['runtime_rows'] + len(new), 'Exact complete mixed batch capacity deltas required')
    return ledger(prefix, namespace)


def _mirror_index(stored, current, prefix_ref):
    """Allow the same root substitution as checked_prefix for an index inside the batch summary."""
    if current == stored:
        return stored
    base = json.loads(STATIC.B.checked(prefix_ref).read_bytes())['base']
    old = STATIC.B._project_root(base['batch'])
    new = STATIC.B._project_root(prefix_ref['path'])
    require(old != new and STATIC.B._project_root(stored['path']) == old
            and STATIC.B._project_root(current['path']) == new
            and current == dict(stored, path=new + stored['path'][len(old):]),
            'Only the original project root may change for a host mirror index')
    A.checked(current)
    return current


def namespace(parent_ref, parent, prior_ref, prior, prefix_ref, prefix, record_inputs, root_storage_plan, *, sources):
    _source_domain(sources, prefix, prior)
    def local_validator(authority):
        index = _mirror_index(authority, sources.summary['class_literals']['index'], prior['base_prefix'])
        return validator(index, sources=sources)
    view = types.SimpleNamespace(**dict(STATIC.__dict__, validator=local_validator))
    result = clone(AFTER.namespace, S=view)(parent_ref, parent, prior_ref, prior, prefix_ref, prefix,
                                          record_inputs, root_storage_plan)
    validate_lineage(prefix, prior, result)
    return result


def _validate_records(sources, records, prior, *, class_blobs=None):
    require(isinstance(records, list) and records, 'Complete nonempty mixed cohort required')
    if class_blobs is not None:
        require(len(class_blobs) == len(records), 'Every actual generated Class blob required')
    cid, uid, fid = (prior[k] for k in ('type_capacity', 'method_capacity', 'field_capacity'))
    validate = validator(sources.summary['class_literals']['index'], sources=sources)
    for index, g in enumerate(records):
        blob = A.checked(g['class_file']).read_bytes() if class_blobs is None else class_blobs[index]
        validate(g, blob, cid, uid, fid)
        cid += 1; uid += 3; fid += len(g['layout']['fields'])
    return cid, uid, fid


def project_units(summary, prefix, prior, namespace, class_blobs, current_units, normal_proof, *,
                  sources, raw_reader=None, progress=None, dispatch_rows=None):
    """Use one private nineteen-role producer, retaining old named metadata."""
    _source_domain(sources, prefix, prior)
    require(summary == sources.summary, 'Exact current original metadata summary required')
    validate_lineage(prefix, prior, namespace)
    _validate_records(sources, namespace['new_normal_additions'], prior, class_blobs=class_blobs)
    derived = load('derived-class-runtime-source')
    helpers = private_module(derived.R, MODULES=dict(derived.R.MODULES))
    primitive = helpers.module('normal-lambda-primitive-runtime-source')
    helpers.MODULES['normal-lambda-primitive-runtime-source'] = private_module(
        primitive, checked_layout=STATIC.P.checked_layout)
    indexed = load('jcls-indexed-name-source')
    modules = load('dynamic-modules-source')
    jcls_body, inverse = indexed.project(helpers.jcls_body)
    def jcls(*args):
        text, names = jcls_body(*args)
        text, proof = modules.class_pool(text, 65, 128)
        require(proof['module_capacity'] == 128, 'Current dynamic Module capacity must remain exact')
        return text, names
    helpers.jcls_body = jcls
    derived = private_module(derived, R=helpers)
    old_fields = derived._append_static_fields
    def append_fields(rows, arena, ranges, records):
        for g in records:
            if g.get('definition_profile') == AFTER.N.PROFILE:
                AFTER.named_fields(rows, arena, ranges, g)
            else:
                old_fields(rows, arena, ranges, [g])
    derived._append_static_fields = append_fields
    def retained(value):
        rows = STATIC.B.retained_after_prefix(value) + [
            (False, copy.deepcopy(g)) for g in value.get('all_named_additions', [])]
        rows.sort(key=lambda row: row[1]['type_id'])
        require([g['type_id'] for _, g in rows] == list(
            range(prefix['appended_ranges']['types'][1], value['type_capacity'])),
            'Complete interleaved retained normal/hidden/named metadata required')
        return rows
    bindings = dict(normal_record=validator(summary['class_literals']['index'], sources=sources),
                    ledger=ledger, retained_after_prefix=retained, D=derived,
                    runtime_source=clone(STATIC.B.runtime_source, D=derived))
    if dispatch_rows is not None:
        bindings['append_dispatch'] = clone(STATIC.B.append_dispatch, append_dispatch_rows=dispatch_rows)
    producer = clone(STATIC.BASE.project_units, **bindings)
    plans, model = producer(summary, prefix, prior, namespace, class_blobs, current_units, normal_proof,
                            raw_reader=raw_reader, progress=progress)
    return plans, dict(model, retained_named_classes=len(prior.get('all_named_additions', [])),
                       retained_named_metadata_exact=True, mixed_ledger_Source_inverse=LEDGER_INVERSE,
                       indexed_JCLS_name_projection=inverse, current_Module_capacity_retained=128,
                       private_producer_instance=True, published_module_globals_modified=False,
                       mixed_rule_counts=rule_counts(namespace['new_normal_additions']))


def rule_counts(records):
    counts = dict(typed_static=0, own_private_REF5=0)
    for g in records:
        key = 'own_private_REF5' if _runtime(g['contract']) is PRIVATE else 'typed_static'
        counts[key] += 1
    return counts


def render(records, sources, failure_symbol, selection, available_symbols, *, prefix, prior):
    """Route unchanged lowerers into one source-owned failure-root bank."""
    _source_domain(sources, prefix, prior)
    require(isinstance(available_symbols, set), 'Explicit qualified available-symbol set required')
    _validate_records(sources, records, prior)
    for g in records:
        plan = g['contract']
        selected_callers(sources, plan, selection)
        selected_member(g['object_constructor'], selection, available_symbols)
        selected_member(plan['implementation_member'], selection, available_symbols)
    def body(g, inputs):
        if _runtime(g['contract']) is PRIVATE:
            return PRIVATE_ASM.body(g, inputs, selection=selection, available_symbols=available_symbols)
        return STATIC.ASM.body(g, inputs)
    writer, inverse = STATIC.F.H.project(STATIC.BASE.S.render, [
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(verify_contract(sources,record['contract']), 'Complete original mixed factory contract required')")],
        dict(verify_contract=verify_contract, ASM=types.SimpleNamespace(body=body)))
    return dict(writer(records, sources, failure_symbol), renderer_source_inverse=inverse,
                mixed_rule_counts=rule_counts(records), available_symbols_scope='explicit current or qualified proposed Code',
                actual_runtime_or_machine_admission=False)


def member_layout(record):
    expected = capture_layout(record['contract'])
    fields = record['layout']['fields']
    require(len(fields) == len(expected['fields']) and all(type(f['id']) is int for f in fields),
            'Every explicit capture-field identity required')
    require(record['layout'] == dict(expected, fields=[dict(field, id=old['id'])
            for field, old in zip(expected['fields'], fields)]), 'Exact rule-specific capture layout required')


_members = clone(STATIC._members, PROFILE=types.SimpleNamespace(domain=domain),
                 member_layout=member_layout, V=types.SimpleNamespace(C=C, I=C.I, semantics=semantics))


def members(sources, records, namespace, assemblies, type_ids, nestmate_proof, *, prefix, prior):
    _source_domain(sources, prefix, prior)
    validate_lineage(prefix, prior, namespace)
    require(records == namespace['new_normal_additions'], 'Whole declared mixed member cohort required')
    end = _validate_records(sources, records, prior)
    require(end == tuple(namespace[k] for k in ('type_capacity', 'method_capacity', 'field_capacity')),
            'Exact complete mixed member tail required')
    return _members(records, namespace, assemblies, type_ids, nestmate_proof, reference_captures=True)


failure_storage = STATIC.B.failure_storage
qualified_mirror_record = STATIC.qualified_mirror_record
named_bootstrap = STATIC.named_bootstrap
PROVENANCE = STATIC.PROVENANCE
