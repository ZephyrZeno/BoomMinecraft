"""Compose checked Supplier<Long> factories with the retained Class graph.

The generated SAM uses the existing Win64 Context32 frame and failure
protocol. A Java long takes two JVM slots and one 64-bit native argv cell.
Only the original Java valueOf implementation may produce the reference.
"""
import importlib.util
import re
import types
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'qualified_long_supplier', Path(__file__).with_name('normal-lambda-long-supplier-source.py'))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
M, S, C, require = F.M, F.S, F.C, F.require
B = S.ASM.B


def boxing_call(plan, method, pc):
    require(F.boxed_domain(plan) and pc == 3, 'Expected Long.valueOf at generated PC 3')
    box = plan['boxing_member']
    # Save RAX before class initialization can clobber volatile registers.
    # No reference is live in the argv cell until the Java call returns.
    return ' mov QWORD PTR [rsp+64],rax\n' + B.BASE.pc_source(method['id'], pc) + f''' lea rcx,boom_class{box['class_id']}
 mov rdx,rbx
 call boom_class_ensure32
 mov rcx,rbx
 lea rdx,[rsp+64]
 call boom_m{box['method']}
'''


# Insert the call before the ordinary guard pass, so both new call boundaries
# receive exactly the same kind/pending handling and first-error cleanup.
_template, TEMPLATE_INVERSE = F.H.project(B.BASE._primitive_template, [
    ("if result.startswith(('L','[')) and result!=plan['implementation_result']:\n"
     "        text+=ref_cast(sam,'rax',result,pc+3)",
     'text+=boxing_call(plan,sam,pc+3)'),
], dict(boxing_call=boxing_call))
_pending = M.clone(B._pending_template, BASE=types.SimpleNamespace(_primitive_template=_template))


def body(g, sources):
    plan = g['contract']
    if plan['rule'] != F.RULE:
        return S.ASM.body(g, sources)
    F.verify_contract(sources, plan)
    blob = C.S.checked(g['class_file']).read_bytes()
    independent = F.semantics(blob, plan, g)
    parent = sources.lookup('bootstrap', 'java/lang/Object')
    require(g['object_constructor'] == C.source_member(sources, parent, '<init>', '()V')
            and g['layout'] == F.capture_layout(plan), 'Original constructor and empty capture layout required')
    text, pending = _pending(g, sources)
    text, pcs = B._all_method_PCs(g, text)
    mid = g['methods'][2]['id']
    calls = pcs['methods']['get']['calls']
    require([row['PC'] for row in calls] == [0, 3] and pcs['methods']['get']['return_PC'] == 6,
            'Complete generated SAM PC mapping required')
    actual = text.split(f'boom_m{mid}_body PROC FRAME\n', 1)[1].split(f'boom_m{mid}_body ENDP', 1)[0]
    guard = (f' cmp DWORD PTR [rbx],0\n jne lambda_m{mid}_throw\n'
             f' cmp QWORD PTR [rbx+16],0\n jne lambda_m{mid}_throw\n')
    position = 0
    for pc, key in ((0, 'implementation_member'), (3, 'boxing_member')):
        entry = plan[key]
        for sequence in (B.BASE.pc_source(mid, pc),
                         f" lea rcx,boom_class{entry['class_id']}\n mov rdx,rbx\n call boom_class_ensure32\n" + guard,
                         f" mov rcx,rbx\n lea rdx,[rsp+64]\n call boom_m{entry['method']}\n" + guard,
                         f" mov QWORD PTR [rsp+{64 if pc == 0 else 320}],rax\n"):
            at = actual.find(sequence, position)
            require(at >= 0, 'Ordered original Class initialization, normal call and 64-bit transfer required')
            position = at + len(sequence)
    require(B.BASE.pc_source(mid, 6) in actual[position:] and 'call boom_runtime_cast' not in actual,
            'Return the boxed reference directly at the original generated return PC')
    return text, dict(capability=F.RULE, independent_actual_Class=independent,
                      actual_three_method_PC_mapping=pcs, template_inverse=TEMPLATE_INVERSE,
                      pending_template_inverse=pending, checked_marshal_spans=B.marshal_bounds(plan),
                      boxing_argv_offset=64, boxing_value_bits=64, full_incoming_kind_and_pending_guard=True,
                      first_Context32_preserved_through_cleanup=True, actual_runtime_or_machine_admission=False)


def caller_entry(member, selection):
    """A class initializer has a class entry and a UID body, with no normal method wrapper."""
    if member['name'] != '<clinit>':
        return M.selected_member(member, selection)
    cid, uid = member['class_id'], member['method']
    rows = [r for r in selection['selected_classes'] if r['class_id'] == cid]
    expected = dict(class_id=cid, name='<clinit>', descriptor='()V',
                    code_sha256=member['code_sha256'], source_sha256=member['class_sha256'])
    require(member['descriptor'] == '()V' and member['access'] & 8 and member['code_sha256']
            and selection['selected_methods'].get(str(uid)) == expected
            and len(rows) == 1 and rows[0]['diagnostic'] is None
            and rows[0]['source_sha256'] == member['class_sha256'] and rows[0]['name'] == member['owner']
            and rows[0]['initializer'] == dict(method=uid, code_sha256=member['code_sha256'], assembly_emitted=True),
            'Selected original Class initializer and Code must match')
    entry, body = f'boom_batch_initialize_{cid}', f'boom_m{uid}_body'
    functions = selection['selected_function_sha256']
    require(all(re.fullmatch('[0-9a-f]{64}', functions.get(name, '')) for name in (entry, body)),
            'Selected original Class initialization procedure and UID body required')
    return dict(original_member=dict(member), selected=expected, entry=entry, body=body,
                entry_sha256=functions[entry], body_sha256=functions[body], actual_graph_admitted=False)


def compose():
    """Keep published profile bindings unchanged, including older static rules."""
    check_record = M.clone(S.record_semantics, semantics=F.semantics)
    validate = M.clone(S.validator, F=F, record_semantics=check_record)
    make = M.clone(S._record, F=F, verify_contract=F.verify_contract, generated_class=F.generated_class)
    static = M.private_module(S, F=F, ASM=types.SimpleNamespace(body=body), semantics=F.semantics,
                              record_semantics=check_record, validator=validate,
                              normal_record=M.clone(S.normal_record, validator=validate),
                              record=M.clone(S.record, S=types.SimpleNamespace(record=make)))
    runtime = M.private_module(M, STATIC=static)
    runtime.selected_callers = M.clone(runtime.selected_callers, selected_member=caller_entry)
    runtime._members = M.clone(M._members, PROFILE=types.SimpleNamespace(domain=runtime.domain),
                               member_layout=runtime.member_layout,
                               V=types.SimpleNamespace(C=C, I=C.I, semantics=runtime.semantics))
    original_preflight, original_render = runtime.preflight, runtime.render

    def preflight(sources, namespace, selection, requests, host_mirrors, *, prefix):
        proof = original_preflight(sources, namespace, selection, requests, host_mirrors, prefix=prefix)
        for plan, targets in zip(proof['contracts'], proof['original_targets']):
            if plan['rule'] == F.RULE:
                targets['original_targets'].append(selected_box(plan, selection))
        return proof

    def render(records, sources, failure_symbol, selection, available_symbols, *, prefix, prior):
        for record in records:
            plan = record['contract']
            if plan['rule'] == F.RULE:
                selected_box(plan, selection, available_symbols)
        return original_render(records, sources, failure_symbol, selection, available_symbols,
                               prefix=prefix, prior=prior)

    runtime.preflight, runtime.render = preflight, render
    return runtime


def selected_box(plan, selection, available_symbols=None):
    require(F.boxed_domain(plan), 'Qualified long supplier required')
    member = plan['boxing_member']
    for original in (plan['implementation_member'], member):
        rows = [r for r in selection['selected_classes'] if r['class_id'] == original['class_id']]
        require(len(rows) == 1 and rows[0]['diagnostic'] is None
                and rows[0]['source_sha256'] == original['class_sha256'] and rows[0]['name'] == original['owner'],
                'Original Class and normal initialization required')
        if available_symbols is not None:
            require(isinstance(available_symbols, set)
                    and {f"boom_m{original['method']}", f"boom_m{original['method']}_body"} <= available_symbols,
                    'Both original entry and body must be available')
    return M.selected_member(member, selection, available_symbols)


R = compose()
