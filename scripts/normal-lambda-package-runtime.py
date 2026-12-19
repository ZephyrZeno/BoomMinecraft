"""Append shared package-visible method references to an existing generated namespace.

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
    plan = PACKAGE.shared_site(sources, host, constant)
    require(domain(plan), 'Unsupported shared method reference')
    return plan


def domain(plan):
    try:
        impl, target, host = plan['implementation'], plan['implementation_member'], plan['host']
        invocation, access = plan['invocation'], plan['module_access']
        return (plan['rule'] == PACKAGE.SHARED_RULE and impl['reference_kind'] == 5 and not impl['interface']
                and invocation['opcode'] == 182 and invocation['reference_kind'] == 5
                and invocation['receiver_source'] == ('capture0' if plan['captures'] else 'SAM0')
                and not invocation['direct_declared_Java_body_required']
                and not invocation['declaring_owner_initialization_requested']
                and not target['access'] & 0x50b and bool(target['code_sha256'])
                and all(target[k] == impl[k] for k in ('name', 'descriptor', 'owner'))
                and host['origin']['loader'] == target['loader'] == access['original_loader']
                and access['mode'] == 'same_original_runtime_package'
                and len(plan['source_instructions']) > 1 and not plan['ordinary_target']['CallerSensitive']
                and not plan['ordinary_target']['signature_polymorphic'])
    except (KeyError, TypeError):
        return False


F = BASE.private_module(PUBLIC.F, RULE=PACKAGE.SHARED_RULE, site=site, generated_class=PACKAGE.generated_class)
selected_callers = BASE.clone(INSTANCE.F.selected_callers, verify_contract=F.verify_contract)


def semantics(blob, plan, record=None):
    require(domain(plan), 'Shared virtual implementation required')
    return PUBLIC.V.semantics(blob, plan, record)


def _record_semantics(record, blob):
    require(record['origin']['generated']['generator'] == PACKAGE.SHARED_RULE,
            'Different generated Class provenance')
    return semantics(blob, record['contract'], record)


_record = BASE.clone(INSTANCE.MIRROR.record, S=F)
_validate = BASE.clone(BASE.PRIVATE.BASE._normal_record, F=F, record_semantics=_record_semantics)


def normal_record(record, blob, cid, uid, fid, *, mirror_authority):
    return BASE.clone(_validate, mirror_authority=mirror_authority)(record, blob, cid, uid, fid)


def _runtime(plan):
    require(domain(plan), 'Invalid shared package method reference')
    return RUNTIME


RUNTIME = SimpleNamespace(F=F, semantics=semantics, record_semantics=_record_semantics,
                          record=_record, normal_record=normal_record)
PRODUCER = BASE.private_module(BASE, _runtime=_runtime, site=site, domain=domain,
                               selected_callers=selected_callers,
                               rule_counts=lambda records: dict(shared_package_REF5=len(records)))
PRODUCER._members = BASE.clone(BASE.STATIC._members, PROFILE=SimpleNamespace(domain=domain),
                               member_layout=PRODUCER.member_layout,
                               V=SimpleNamespace(C=C, I=C.I, semantics=semantics))
propose, namespace, members = PRODUCER.propose, PRODUCER.namespace, PRODUCER.members
project_units = BASE.clone(SUPPORT._producer, MIXED=PRODUCER)()


def dispatch(sources, plan, selection, available_symbols, read_class):
    """Reconstruct the entire receiver domain from locked Class bytes and layouts."""
    F.verify_contract(sources, plan)
    require(selection['dispatch_rows_pruned'] is False and isinstance(available_symbols, set),
            'Complete original receiver domain required')
    member = plan['implementation_member']
    with C.S.checked(sources.summary['layouts']).open(encoding='utf8') as stream:
        reader = VIRTUAL.VirtualDispatchProjector(sources.classes, map(json.loads, stream), read_class)
    table = reader.project(member['class_id'], member['name'], member['descriptor'])
    require(table['resolved_method'] == member['method'] and table['resolved_owner'] == member['class_id']
            and table['receiver_constraint'] == table['symbolic_owner'] == member['class_id']
            and table['normal_layout_domain_unpruned_by_selection'] and table['array_target'] is None,
            'Wrong package-visible virtual declaration or receiver')
    entries = []
    for fact in table['target_declarations']:
        target = C.source_member(sources, sources.classes[fact['class_id']], fact['name'], fact['descriptor'])
        require(target['method'] == fact['method'] and target['class_sha256'] == fact['Class_SHA256']
                and target['code_sha256'] == fact['Code_SHA256'] and target['access'] == fact['access']
                and not target['access'] & 0x50a, 'Virtual receiver has no matching concrete Java entry')
        entries.append(BASE.selected_member(target, selection, available_symbols))
    require({r['original_member']['method'] for r in entries} ==
            {r['target'] for r in table['rows'] if r['target'] is not None}, 'Missing virtual target')
    names = VIRTUAL.dispatch_symbols(table)
    require(available_symbols.isdisjoint(names.values()), 'Generated virtual table already defined')
    return dict(table=table, names=names, entries=entries, assembly=VIRTUAL.render_virtual_dispatch(table),
                receiver_pruning=False, linked=False, executed=False)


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
    return text, dict(proof, capability=PACKAGE.SHARED_RULE, ordinary_virtual_dispatch=True)


def render(record, sources, failure_symbol, selection, available_symbols, read_class, *, prefix, prior):
    """Return assembly for the factory, the SAM, its dispatch thunk and the failure root."""
    PRODUCER._source_domain(sources, prefix, prior)
    PRODUCER._validate_records(sources, [record], prior)
    plan = record['contract']
    selected_callers(sources, plan, selection)
    BASE.selected_member(record['object_constructor'], selection, available_symbols)
    BASE.selected_member(plan['implementation_member'], selection, available_symbols)
    proof = dispatch(sources, plan, selection, available_symbols, read_class)
    route = dict(kind='generated-package-dispatch', label=proof['names']['label'], projection=proof['table'],
                 declaring_owner_initialized=False, direct_declaration_body=False)

    def body(g, inputs):
        require(g == record and inputs is sources, 'Only the qualified factory can be emitted')
        return _body(g, inputs, route, selection, available_symbols)

    writer, inverse = BASE.STATIC.F.H.project(BASE.STATIC.BASE.S.render, [
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(verify_contract(sources, record['contract']), 'Original package reference required')")],
        dict(verify_contract=F.verify_contract, ASM=SimpleNamespace(body=body)))
    result = writer([record], sources, failure_symbol)
    return dict(result, dispatch=proof, renderer_source_inverse=inverse,
                actual_graph_installed=False, linked=False, executed=False)
