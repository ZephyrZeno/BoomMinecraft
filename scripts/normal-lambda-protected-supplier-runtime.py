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


_boxed_semantics, BOX_READER_INVERSE = F.X.project(I.V.semantics, [
    ("elif C.reference(wanted)and returned!=wanted:sam.append((192,wanted if wanted.startswith('[')else wanted[1:-1]))",
     "elif returned=='J' and wanted=='Ljava/lang/Long;':sam.append((184,'java/lang/Long','valueOf','(J)Ljava/lang/Long;',False,None))")
], {})


def semantics(blob, plan, record=None):
    F.validate(plan)
    reader = _boxed_semantics if plan['rule'] == F.BOX_RULE else I.V.semantics
    return reader(blob, plan, record)


def record_semantics(record, blob):
    return semantics(blob, record['contract'], record)


def normal_record(record, blob, cid, uid, fid, *, mirror_authority=None):
    check = M.clone(I.validator(mirror_authority), record_semantics=record_semantics)
    return check(record, blob, cid, uid, fid)


def domain(plan):
    if plan.get('rule') not in (F.RULE, F.BOX_RULE):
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
    return SimpleNamespace(F=contract, record=mirror_record, normal_record=normal_record,
                           semantics=semantics, record_semantics=record_semantics)


PROFILE = profile()


def runtime_for(plan):
    require(domain(plan), 'Expected a bound protected Supplier')
    return PROFILE


def counts(records):
    require(all(domain(g['contract']) for g in records), 'Unexpected factory rule')
    boxed = sum(g['contract']['rule'] == F.BOX_RULE for g in records)
    result = dict(protected_abstract_supplier=len(records) - boxed)
    if boxed:
        result['protected_long_supplier'] = boxed
    return result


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
    require(targets and (uid not in targets or F.concrete_long(member))
            and sorted(targets) == [m['method'] for m in table['targets']],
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
    if plan['rule'] == F.BOX_RULE:
        F.validate(plan)
        box = plan['boxing_member']
        owner, = [r for r in selection['selected_classes'] if r['class_id'] == box['class_id']]
        require(owner['diagnostic'] is None and owner['name'] == F.LONG
                and owner['source_sha256'] == box['class_sha256']
                and {f"boom_class{box['class_id']}", 'boom_class_ensure32',
                     f"boom_m{box['method']}", f"boom_m{box['method']}_body"} <= available,
                'Original Long initialization, entry and body required')
        M.selected_member(box, selection, available)
    return dict(kind='source-owned-instance-handle-dispatch', label=table['invocation'], table=table,
                declaring_owner_initialized=False, direct_declaration_body=False,
                receiver_pruning=False, original_target_execution_proven=False)


def boxing_call(plan, method):
    """Save the full long before class initialization can clobber RAX."""
    F.validate(plan)
    require(plan['rule'] == F.BOX_RULE, 'Bound long Supplier required')
    box = plan['boxing_member']
    # aload_0, getfield c0 and invokevirtual occupy seven bytecode bytes.
    # The common pending pass guards both calls before any result is consumed.
    return (' mov QWORD PTR [rsp+64],rax\n' + A.A.pc_source(method['id'], 7)
            + f" lea rcx,boom_class{box['class_id']}\n mov rdx,rbx\n call boom_class_ensure32\n"
              f" mov rcx,rbx\n lea rdx,[rsp+64]\n call boom_m{box['method']}\n")


_boxed_body, BOX_INVERSE = F.X.project(A.A.OLD.body, [
    ("text+=ref_cast(sam,'rax',result,pc+3)", "text+=boxing_call(plan,sam)"),
], dict(boxing_call=boxing_call))

# The ordinary instance template expects checkcast for a changed reference
# result. This exact conversion uses invokestatic at PC 7 instead.
_boxed_template, VIRTUAL_BOX_INVERSE = F.X.project(A.A.body, [
    (A._old_binding_guard, "check(kind == 5 and binding == _checked_binding, 'Expected original virtual route')"),
    (A._old_member_guard, "check(plan['rule'] == BOX_RULE, 'Expected bound long Supplier')"),
    (A._old_after, 'after=call_source(g,binding)'),
    ("result_cast = result.startswith(('L', '[')) and result != plan['implementation_result']",
     "result_cast = False"),
    ('target_original_dispatch=binding', 'target_instance_binding=binding'),
], dict(OLD=SimpleNamespace(body=_boxed_body), BOX_RULE=F.BOX_RULE, call_source=I.ASM.call_source))


def lower_body(g, inputs, route, binding, selection, available):
    boxed = g['contract']['rule'] == F.BOX_RULE
    template = _boxed_template if boxed else M.clone(A._instance_template, call_source=I.ASM.call_source)
    lower = M.clone(A.body, F=PROFILE.F, domain=domain, _instance_template=template, binding=binding,
                    V=SimpleNamespace(S=A.V.S, semantics=semantics))
    text, evidence = lower(g, inputs, route, selection=selection, available_symbols=available)
    if boxed:
        mapping = evidence['actual_three_method_PC_mapping']['methods']['get']
        require([(r['PC'], r['opcode']) for r in mapping['calls']] == [(4, 182), (7, 184)]
                and mapping['return_PC'] == 10, 'Actual bound dispatch and Long.valueOf PCs required')
        evidence.update(original_instance_template_inverse=VIRTUAL_BOX_INVERSE,
                        boxing_inverse=BOX_INVERSE, boxing_reader_inverse=BOX_READER_INVERSE,
                        boxing_value_bits=64, boxing_argv_offset=64)
    return text, evidence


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
    def body(g, inputs):
        plan = g['contract']
        R.selected_callers(inputs, plan, selection)
        M.selected_member(g['object_constructor'], selection, available)
        route = binding(inputs, plan, selection, available)
        text, evidence = lower_body(g, inputs, route, binding, selection, available)
        mid = g['methods'][2]['id']
        sam = text.split(f'boom_m{mid}_body PROC FRAME\n', 1)[1].split(f'boom_m{mid}_body ENDP', 1)[0]
        guard = (f" call {route['label']}\n cmp DWORD PTR [rbx],0\n jne lambda_m{mid}_throw\n"
                 f" cmp QWORD PTR [rbx+16],0\n jne lambda_m{mid}_throw\n")
        boxed = plan['rule'] == F.BOX_RULE
        require(sam.count(guard) == 1 and sam.count('call boom_class_ensure32') == int(boxed)
                and f"call boom_m{plan['implementation_member']['method']}\n" not in sam,
                'Expected guarded virtual invocation on the captured receiver')
        return text, dict(evidence, capability=plan['rule'])

    writer, inverse = F.X.project(I.R.S.render, [
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(verify(sources, record['contract']), 'Original protected reference required')")
    ], dict(verify=R.verify_contract, ASM=SimpleNamespace(body=body)))
    return dict(writer(records, sources, failure_symbol), dispatch=dispatch,
                preflight_inverse=R.preflight_inverse, renderer_source_inverse=inverse,
                actual_runtime_or_machine_admission=False)
