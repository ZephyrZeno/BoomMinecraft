"""Append package-visible method references to an existing generated namespace.

The Java target is chosen by a full virtual receiver table. The normal public
and private factory rules retain their original eligibility checks.
"""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = spec_from_file_location('package_runtime_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SUPPORT = _load('normal-lambda-retained-runtime-source')
BASE = SUPPORT.MIXED
PACKAGE = _load('normal-lambda-package-instance-source')
INSTANCE = _load('normal-lambda-instance-cohort-runtime-source')
VIRTUAL = _load('generated-virtual-dispatch-source')
PUBLIC = INSTANCE.R.ASM
C, require = BASE.C, BASE.require


def site(sources, host, constant):
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp) and raw.cp[constant]
            and raw.cp[constant][0] == 18, 'Original InvokeDynamic constant required')
    bootstrap, _ = raw.cp[constant][1]
    handle, args = raw.bootstraps[bootstrap]
    require(0 < handle < len(raw.cp) and raw.cp[handle] and raw.cp[handle][0] == 15
            and len(args) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] for i in args)
            and tuple(raw.cp[i][0] for i in args) == (16, 15, 16), 'Expected standard metafactory arguments')
    rows = PUBLIC.F.occurrences(sources, host, constant)
    resolve = PACKAGE.site if len(rows) == 1 else PACKAGE.shared_site
    target = PACKAGE.C.handle(raw, args[1])
    if len(rows) == 1 and target['reference_kind'] == 5 and not target['interface']:
        cls = sources.lookup(host['origin']['loader'], target['owner'])
        if cls and not cls['access'] & 1:
            member = PACKAGE.C.source_member(sources, cls, target['name'], target['descriptor'])
            if PACKAGE.bound_public_member(cls['access'], member['access']):
                resolve = PACKAGE.bound_site
    plan = resolve(sources, host, constant)
    require(domain(plan) and F.instructions(plan) == rows, 'Unsupported package method reference')
    return plan


def domain(plan):
    try:
        impl, target, host = plan['implementation'], plan['implementation_member'], plan['host']
        invocation, access = plan['invocation'], plan['module_access']
        bound_owner = plan['rule'] == PACKAGE.BOUND_OWNER_RULE
        if plan['rule'] == PACKAGE.RULE or bound_owner:
            if 'source_instructions' in plan or not plan.get('source_instruction'):
                return False
        elif plan['rule'] == PACKAGE.SHARED_RULE:
            rows = plan['source_instructions']
            if not isinstance(rows, list) or len(rows) < 2 or rows[0] != plan['source_instruction']:
                return False
        else:
            return False
        if bound_owner:
            declaration = access['declaring_Class_module_record']
            if (not plan['captures'] or declaration['type_id'] != target['class_id']
                    or not PACKAGE.bound_public_member(declaration['raw_access'], target['access'])
                    or plan['access_proof'] != 'bound_public_instance_with_package_owner_loader_and_module'):
                return False
        elif target['access'] & 0x50b:
            return False
        return (impl['reference_kind'] == 5 and not impl['interface']
                and invocation['opcode'] == 182 and invocation['reference_kind'] == 5
                and invocation['receiver_source'] == ('capture0' if plan['captures'] else 'SAM0')
                and not invocation['direct_declared_Java_body_required']
                and not invocation['declaring_owner_initialization_requested']
                and bool(target['code_sha256'])
                and all(target[k] == impl[k] for k in ('name', 'descriptor', 'owner'))
                and host['origin']['loader'] == target['loader'] == access['original_loader']
                and access['mode'] == 'same_original_runtime_package'
                and not plan['ordinary_target']['CallerSensitive']
                and not plan['ordinary_target']['signature_polymorphic'])
    except (KeyError, TypeError):
        return False


F = BASE.private_module(PUBLIC.F, RULE=PACKAGE.SHARED_RULE, site=site, generated_class=PACKAGE.generated_class)
selected_callers = BASE.clone(INSTANCE.F.selected_callers, verify_contract=F.verify_contract)


def semantics(blob, plan, record=None):
    require(domain(plan), 'Package virtual implementation required')
    return PUBLIC.V.semantics(blob, plan, record)


def _record_semantics(record, blob):
    require(record['origin']['generated']['generator'] == record['contract']['rule'],
            'Different generated Class provenance')
    return semantics(blob, record['contract'], record)


_record = BASE.clone(INSTANCE.MIRROR.record, S=F)
_validate = BASE.clone(BASE.PRIVATE.BASE._normal_record, F=F, record_semantics=_record_semantics)


def normal_record(record, blob, cid, uid, fid, *, mirror_authority):
    return BASE.clone(_validate, mirror_authority=mirror_authority)(record, blob, cid, uid, fid)


def _runtime(plan):
    require(domain(plan), 'Invalid package method reference')
    return RUNTIME


RUNTIME = SimpleNamespace(F=F, semantics=semantics, record_semantics=_record_semantics,
                          record=_record, normal_record=normal_record)


def _rule_counts(records):
    shared = sum(record['contract']['rule'] == PACKAGE.SHARED_RULE for record in records)
    counts = {}
    if shared:
        counts['shared_package_REF5'] = shared
    if len(records) > shared:
        counts['package_REF5'] = len(records) - shared
    return counts


PRODUCER = BASE.private_module(BASE, _runtime=_runtime, site=site, domain=domain,
                               selected_callers=selected_callers,
                               rule_counts=_rule_counts)
PRODUCER._members = BASE.clone(BASE.STATIC._members, PROFILE=SimpleNamespace(domain=domain),
                               member_layout=PRODUCER.member_layout,
                               V=SimpleNamespace(C=C, I=C.I, semantics=semantics))
propose, namespace, members = PRODUCER.propose, PRODUCER.namespace, PRODUCER.members
project_units = BASE.clone(SUPPORT._producer, MIXED=PRODUCER)()


def receiver_tables(sources, plans, read_class):
    """Use the same complete virtual receiver domain for selection and code emission."""
    with C.S.checked(sources.summary['layouts']).open(encoding='utf8') as stream:
        reader = VIRTUAL.VirtualDispatchProjector(sources.classes, map(json.loads, stream), read_class)
    tables = {}
    for plan in plans:
        F.verify_contract(sources, plan)
        member = plan['implementation_member']
        uid = member['method']
        if uid in tables:
            require(tables[uid]['member'] == member, 'Different virtual targets share a method slot')
            continue
        table = reader.project(member['class_id'], member['name'], member['descriptor'])
        require(table['resolved_method'] == member['method'] and table['resolved_owner'] == member['class_id']
                and table['receiver_constraint'] == table['symbolic_owner'] == member['class_id']
                and table['normal_layout_domain_unpruned_by_selection'] and table['array_target'] is None,
                'Wrong package-visible virtual declaration or receiver')
        targets = []
        for fact in table['target_declarations']:
            target = C.source_member(sources, sources.classes[fact['class_id']], fact['name'], fact['descriptor'])
            require(target['method'] == fact['method'] and target['class_sha256'] == fact['Class_SHA256']
                    and target['code_sha256'] == fact['Code_SHA256'] and target['access'] == fact['access']
                    and not target['access'] & 0x50a, 'Virtual receiver has no matching concrete Java entry')
            targets.append(target)
        tables[uid] = dict(member=member, table=table, targets=targets)
    return tables


def _bind(projection, selection, available_symbols):
    require(selection['dispatch_rows_pruned'] is False and isinstance(available_symbols, set),
            'Complete original receiver domain required')
    table = projection['table']
    entries = [BASE.selected_member(target, selection, available_symbols) for target in projection['targets']]
    require({r['original_member']['method'] for r in entries} ==
            {r['target'] for r in table['rows'] if r['target'] is not None}, 'Missing virtual target')
    names = VIRTUAL.dispatch_symbols(table)
    require(available_symbols.isdisjoint(names.values()), 'Generated virtual table already defined')
    return dict(table=table, names=names, entries=entries, assembly=VIRTUAL.render_virtual_dispatch(table),
                receiver_pruning=False, linked=False, executed=False)


def dispatch(sources, plan, selection, available_symbols, read_class):
    projection = receiver_tables(sources, [plan], read_class)[plan['implementation_member']['method']]
    return _bind(projection, selection, available_symbols)


def _body(record, sources, route, selection, available_symbols):
    """Use the instance ABI with a reconstructed table and no direct-call path."""
    def checked_binding(inputs, plan, selected, available):
        require(inputs is sources and plan == record['contract'] and selected == selection
                and available == available_symbols and route['label'] == VIRTUAL.dispatch_symbols(
                    route['projection'])['label'], 'Different virtual dispatch recipe')
        return route

    def invoke(g, binding):
        require(binding == route and binding['kind'] == 'generated-package-dispatch',
                'Only the verified virtual thunk is callable')
        return PUBLIC.call_source(g, dict(label=binding['label'], kind='ordinary-original-dispatch'))

    template = BASE.clone(PUBLIC._instance_template, call_source=invoke)
    lower = BASE.clone(PUBLIC.body, F=F, domain=domain, binding=checked_binding, _instance_template=template)
    text, proof = lower(record, sources, route, selection=selection, available_symbols=available_symbols)
    return text, dict(proof, capability=record['contract']['rule'], ordinary_virtual_dispatch=True)


def render_batch(records, sources, failure_symbol, selection, available_symbols, read_class, *, prefix, prior):
    """Emit one factory per original constant and one virtual table per declaration."""
    PRODUCER._source_domain(sources, prefix, prior)
    PRODUCER._validate_records(sources, records, prior)
    tables = receiver_tables(sources, [g['contract'] for g in records], read_class)
    bindings, dispatches = {}, {}
    for record in records:
        plan = record['contract']
        label = plan['binding_label']
        require(label not in bindings, 'Duplicate package factory binding')
        selected_callers(sources, plan, selection)
        BASE.selected_member(record['object_constructor'], selection, available_symbols)
        member = plan['implementation_member']
        BASE.selected_member(member, selection, available_symbols)
        uid = member['method']
        symbol = VIRTUAL.dispatch_symbols(tables[uid]['table'])['label']
        if symbol not in dispatches:
            dispatches[symbol] = _bind(tables[uid], selection, available_symbols)
        require(dispatches[symbol]['table']['resolved_method'] == uid, 'Generated dispatch symbol collision')
        bindings[label] = symbol

    def body(g, inputs):
        require(inputs is sources, 'Different package factory inputs')
        symbol = bindings[g['contract']['binding_label']]
        route = dict(kind='generated-package-dispatch', label=symbol, projection=dispatches[symbol]['table'],
                     declaring_owner_initialized=False, direct_declaration_body=False)
        return _body(g, inputs, route, selection, available_symbols)

    writer, inverse = BASE.STATIC.F.H.project(BASE.STATIC.BASE.S.render, [
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(verify_contract(sources, record['contract']), 'Original package reference required')")],
        dict(verify_contract=F.verify_contract, ASM=SimpleNamespace(body=body)))
    result = writer(records, sources, failure_symbol)
    return dict(result, dispatches=dispatches, bindings=bindings, renderer_source_inverse=inverse,
                actual_graph_installed=False, linked=False, executed=False)


def render(record, sources, failure_symbol, selection, available_symbols, read_class, *, prefix, prior):
    """Preserve the single-factory output shape."""
    result = render_batch([record], sources, failure_symbol, selection, available_symbols, read_class,
                          prefix=prefix, prior=prior)
    symbol = result.pop('bindings')[record['contract']['binding_label']]
    result['dispatch'] = result.pop('dispatches')[symbol]
    return result
