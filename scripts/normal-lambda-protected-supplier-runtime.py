"""Compile captured protected Suppliers using the ordinary class and Context32 ABIs.

The classfile is derived from the original method handle. Linking requires
independent Java entry and body evidence for every selected virtual target.
"""
import importlib.util
from pathlib import Path
from types import SimpleNamespace

spec = importlib.util.spec_from_file_location(
    'protected_virtual_dispatch', Path(__file__).with_name('normal-lambda-protected-supplier-dispatch.py'))
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
F, C, require = T.F, T.C, T.require
M = T.load('normal-lambda-mixed-after-named-runtime-source')
I = T.load('normal-lambda-instance-cohort-runtime-source')
A = I.ASM.OLD
shared = I.F.BASE


def domain(plan):
    if plan.get('rule') != F.RULE:
        return False
    F.validate(plan)
    return True


def declaration(plan):
    F.validate(plan)
    return dict(original_member=plan['implementation_member'], virtual=True,
                direct_declaration_body=False, original_target_execution_proven=False)


def profile():
    """Reuse the existing typed records without broadening public method access."""
    contract = M.private_module(shared, site=F.site, generated_class=F.generated_class)
    mirror_record = M.clone(I.MIRROR.record, S=contract)
    return SimpleNamespace(F=contract, record=mirror_record, normal_record=I.normal_record,
                           semantics=I.V.semantics, record_semantics=I.B.record_semantics)


PROFILE = profile()


def runtime_for(plan):
    require(domain(plan), 'Expected a bound protected Supplier')
    return PROFILE


def counts(records):
    require(all(domain(g['contract']) for g in records), 'Unexpected factory rule')
    return dict(protected_abstract_supplier=len(records))


def compose():
    # A declaration with no Code must never be admitted as a normal Java body.
    runtime = M.private_module(M, site=F.site, domain=domain, _runtime=runtime_for, rule_counts=counts)
    runtime.preflight, inverse = F.X.project(M.preflight, [
        ("selected_member(plan['implementation_member'], selection)", 'declaration(plan)')
    ], dict(site=F.site, verify_contract=runtime.verify_contract, selected_callers=runtime.selected_callers,
            declaration=declaration))
    runtime.preflight_inverse = inverse
    runtime._members = M.clone(M._members, PROFILE=SimpleNamespace(domain=domain),
                               member_layout=runtime.member_layout,
                               V=SimpleNamespace(C=C, I=C.I, semantics=runtime.semantics))
    return runtime


R = compose()


def selected_route(plan, table, selection, available):
    """Require every concrete original method, including non-host platforms."""
    member = plan['implementation_member']
    uid = member['method']
    require(table['member'] == dict(member, uid=uid, interface=False)
            and table['invocation'] == f'boom_handle_invoke_{uid}_0'
            and table['label'] == f'boom_handle_vtable_{uid}_0'
            and table['array_target'] is None and table['array_error'] == 13,
            'Wrong virtual declaration or invocation identity')
    receivers = [row['receiver'] for row in table['rows']]
    require(receivers and receivers == sorted(set(receivers))
            and all((row['target'] is None and row['error'] == 14) or
                    (type(row['target']) is int and row['error'] == 0) for row in table['rows']),
            'Ordered Java dispatch rows required')
    targets = {row['target'] for row in table['rows'] if row['target'] is not None}
    require(targets and uid not in targets and sorted(targets) == [m['method'] for m in table['targets']],
            'Missing, duplicate or abstract target')
    require({'boom_batch_virtual_invoke', 'boom_t' + str(member['class_id'])} <= available,
            'Virtual dispatch kernel and host runtime type required')
    for target in table['targets']:
        entry = 'boom_m' + str(target['method'])
        require(target['name'] == member['name'] and target['descriptor'] == member['descriptor']
                and target['access'] & 7 in (1, 4) and not target['access'] & 0x508
                and entry + '_body' in available and entry not in selection['unprovided_diagnostic_symbols'],
                'Concrete original dispatch target and actual body required')
        M.selected_member(target, selection, available)
    return dict(kind='source-owned-instance-handle-dispatch', label=table['invocation'], table=table,
                declaring_owner_initialized=False, direct_declaration_body=False,
                receiver_pruning=False, original_target_execution_proven=False)


def render(records, sources, failure_symbol, selection, available, *, prefix, prior):
    """Rebuild the complete receiver set before emitting any invocation."""
    R._source_domain(sources, prefix, prior)
    R._validate_records(sources, records, prior)
    plans = [g['contract'] for g in records]
    dispatch = T.project(sources, plans, prefix, prior)
    tables = {table['member']['uid']: table for table in dispatch['tables']}

    def binding(inputs, plan, selected, symbols):
        require(inputs is sources and selected is selection and symbols is available
                and plan in plans, 'Assembly must consume this exact source selection')
        return selected_route(plan, tables[plan['implementation_member']['method']], selected, symbols)

    # Reuse the verified virtual-call template, with the same kind/pending
    # guards as ordinary method handles and actual generated bytecode offsets.
    template = M.clone(A._instance_template, call_source=I.ASM.call_source)
    lower = M.clone(A.body, F=PROFILE.F, domain=domain, _instance_template=template, binding=binding)

    def body(g, inputs):
        plan = g['contract']
        R.selected_callers(inputs, plan, selection)
        M.selected_member(g['object_constructor'], selection, available)
        route = binding(inputs, plan, selection, available)
        text, evidence = lower(g, inputs, route, selection=selection, available_symbols=available)
        mid = g['methods'][2]['id']
        sam = text.split(f'boom_m{mid}_body PROC FRAME\n', 1)[1].split(f'boom_m{mid}_body ENDP', 1)[0]
        guard = (f" call {route['label']}\n cmp DWORD PTR [rbx],0\n jne lambda_m{mid}_throw\n"
                 f" cmp QWORD PTR [rbx+16],0\n jne lambda_m{mid}_throw\n")
        require(sam.count(guard) == 1 and 'call boom_class_ensure32' not in sam
                and f"call boom_m{plan['implementation_member']['method']}\n" not in sam,
                'Guarded virtual dispatch without abstract or static invocation required')
        return text, dict(evidence, capability=F.RULE)

    writer, inverse = F.X.project(I.R.S.render, [
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(verify(sources, record['contract']), 'Original protected reference required')")
    ], dict(verify=R.verify_contract, ASM=SimpleNamespace(body=body)))
    return dict(writer(records, sources, failure_symbol), dispatch=dispatch,
                preflight_inverse=R.preflight_inverse, renderer_source_inverse=inverse,
                actual_runtime_or_machine_admission=False)
