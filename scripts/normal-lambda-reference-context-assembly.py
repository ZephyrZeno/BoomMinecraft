"""Render ordinary static reference Lambdas with the full Context32 boundaries.

The original reference contract, independently verified Class and ordinary-call
proof precede lowering through the maintained Context template. No primitive
rule, runtime identity or namespace identity is invented for a reference site.
"""
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('reference_context_original_contract', 'normal-lambda-static-cohort-source.py')
B = load('reference_context_published_boundaries', 'normal-lambda-ref-z-static-assembly.py')
STATIC = load('reference_context_preserved_legacy', 'normal-lambda-bulk-static-assembly.py')
VERIFY = load('reference_context_independent_Class', 'verify-normal-lambda-shared-cp-source.py')
check = F.require


# Public-module projections supply their own contract module to body().
_boxed_predicate = F.boolean_result


def _boolean_sam(generated):
    """Read the call PCs from the verified generated Code, including compact local loads."""
    plan = generated['contract']
    check(F.boolean_result(plan), 'Boxed predicate contract required')
    raw = B.SOURCE.I.Source(B.SOURCE.S.checked(generated['class_file']).read_bytes())
    key = plan['sam_name'], plan['sam_descriptor']
    [decl] = [m for m in raw.methods if (m['name'], m['descriptor']) == key]
    [method] = [m for m in generated['methods'] if (m['name'], m['descriptor']) == key]
    code = raw.code(decl)['bytes']
    check(method['code_length'] == len(code) and method['code_sha256'] == hashlib.sha256(code).hexdigest(),
          'Changed predicate SAM Code')
    ops = list(B.SOURCE.I.stream(code))
    check([op['opcode'] for op in ops[-3:]] == [184, 182, 172]
          and not any(182 <= op['opcode'] <= 186 for op in ops[:-3]),
          'Expected invokestatic followed by Boolean.booleanValue and ireturn')
    target, unbox = ops[-3:-1]
    check(raw.member(target['operand']['Constant']) ==
          {k: plan['implementation'][k] for k in ('owner', 'name', 'descriptor', 'interface')}
          and raw.member(unbox['operand']['Constant']) ==
          dict(owner='java/lang/Boolean', name='booleanValue', descriptor='()Z', interface=False),
          'Different predicate target or unboxing Methodref')
    return method, code, ops, target['pc']


def _unbox(text, plan, mid, pc):
    """Call the normal entry on final Boolean after checking the original static call."""
    target = plan['implementation_member']['method']
    uid = plan['result_unbox']['method']
    throw = f'lambda_m{mid}_throw'
    guard = (f' cmp DWORD PTR [rbx],0\n jne {throw}\n'
             f' cmp QWORD PTR [rbx+16],0\n jne {throw}\n')
    caller = f' call boom_m{target}\n' + guard + f' cmp DWORD PTR [rbx],0\n jne {throw}\n'
    result = B.BASE.normalize_result('Z') + ' mov QWORD PTR [rsp+320],rax\n'
    check(text.count(caller + result) == 1 and text.count(f'lambda_m{mid}_null:\n mov DWORD PTR [rbx],4\n') == 1,
          'Expected a guarded implementation call and the SAM null exception path')
    # Only the unboxed primitive may be narrowed. Preserve the object in the
    # first outgoing argument cell until the Java method consumes it.
    added = (B.BASE.pc_source(mid, pc) +
             f' test rax,rax\n jz lambda_m{mid}_null\n mov QWORD PTR [rsp+64],rax\n'
             f' mov rcx,rbx\n lea rdx,[rsp+64]\n call boom_m{uid}\n' + guard)
    offset = text.index(caller + result) + len(caller)
    emitted = text[:offset] + added + text[offset:]
    check(emitted[:offset] + emitted[offset + len(added):] == text, 'Predicate adapter inverse')
    return emitted, dict(method=uid, opcode=182, actual_pc=pc, null_kind=4, guarded=True,
                         offset=offset, added=added, complete_inverse=True)


def body(generated, sources):
    original = generated['contract']
    handler = original['sam_result'] == 'V' and F.thread_handler(original)
    predicate = _boxed_predicate(original)
    if not (handler or predicate):
        check(original['rule'] == F.C.RULE and F.domain(original),
              'Original ordinary static reference contract required')
    F.verify_contract(sources, original)
    int_callback = original['sam_result'] == 'I' and (F.reference_to_int(original) or F.static_comparator(original))
    action = original['sam_result'] == 'V' and F.reference_action(original)
    void_callback = action or handler or (original['sam_result'] == 'V' and (
        F.reference_consumer(original) or F.captured_consumer(original) or F.captured_biconsumer(original)))
    try:
        host = sources.classes[original['host']['class_id']]
        target = sources.classes[original['implementation_member']['class_id']]
        interface = sources.classes[original['interface']['class_id']]
        boundary = B.SOURCE.ordinary_static_boundary(sources, host, target,
            original['implementation_member'], interface,
            original['implementation_arguments'], original['implementation_result'])
    except ValueError:
        if void_callback or int_callback or predicate:
            raise
        # Existing contracts outside the ordinary exact-static access domain
        # retain their previous renderer and its separately stated scope.
        return STATIC.body(generated, sources)
    if action:
        check(all(original[key] == value for key, value in boundary.items())
              and bool(target['access'] & 0x200) == original['action_interface_owner'],
              'Static action declaration or loader boundary changed')
    if boundary['ordinary_target']['CallerSensitive']:
        check(not (void_callback or int_callback or predicate), 'Caller-sensitive callback')
        return STATIC.body(generated, sources)
    check(all(F.C.reference(t) for t in original['captures'] + original['sam_arguments'] + original['instantiated_arguments'])
          and (void_callback or int_callback or predicate or all(F.C.reference(original[key]) for key in
                               ('sam_result', 'instantiated_result', 'implementation_result'))),
          'Expected a supported reference, void, integer or boolean callback')
    before = hashlib.sha256(json.dumps(generated, sort_keys=True).encode()).hexdigest()
    blob = B.SOURCE.S.checked(generated['class_file']).read_bytes()
    class_proof = VERIFY.semantics(blob, original, generated)
    parent = sources.lookup('bootstrap', 'java/lang/Object')
    check(generated['object_constructor'] == B.SOURCE.source_member(sources, parent, '<init>', '()V'),
          'Original Object constructor normal entry required')
    spans = B.marshal_bounds(original)
    template, pending = B._pending_template(generated, sources)

    def template_once(record, inputs):
        check(record is generated and inputs is sources, 'Only this independently checked reference record')
        return template

    projected = B._projected
    replacements = [
        ("ordinary=plan['ordinary_target']", "ordinary=_reference_boundary['ordinary_target']"),
        ("check(plan['rule']==RULE and plan['implementation']['reference_kind']==6 and plan['primitive_type_adaptation']=='exact_descriptor_identity_only',\n        'Explicit original static exact primitive source rule')",
         "check(_reference_contract_matches(plan),'Replayed original static reference contract required')"),
    ]
    edits = []
    for before_text, after_text in replacements:
        check(projected.count(before_text) == 1, 'Exact published reference-template seam')
        projected = projected.replace(before_text, after_text, 1)
        edits.append(dict(before=before_text, after=after_text))
    restored = projected
    for edit in reversed(edits):
        check(restored.count(edit['after']) == 1, 'Exact reference-template inverse seam')
        restored = restored.replace(edit['after'], edit['before'], 1)
    check(restored == B._projected, 'Whole published template function inverse')
    scope = dict(B.BASE.__dict__, _ref_z_domain=lambda plan: plan == original,
        _ref_z_template=template_once, _reference_contract_matches=lambda plan: plan == original,
        _reference_boundary=boundary)
    exec(compile(projected, str(Path(__file__).resolve()), 'exec'), scope)
    if predicate:
        sam = _boolean_sam(generated)
        scope['actual_sam'] = lambda record: sam if record is generated else _boolean_sam(record)
    text, proof = scope['primitive_body'](generated, sources)
    if predicate:
        text, proof['result_unbox'] = _unbox(text, original, sam[0]['id'], sam[2][-2]['pc'])
        proof['complete_shared_original_instructions'] = F.instructions(original)
    text, PCs = B._all_method_PCs(generated, text)
    check(before == hashlib.sha256(json.dumps(generated, sort_keys=True).encode()).hexdigest(),
          'Recorded rule, provenance, identities and Class metadata must remain unchanged')
    if int_callback:
        check(text.count(' mov eax,eax\n mov QWORD PTR [rsp+320],rax\n') == 1,
              'Expected a single 32-bit callback result stored in the Java value cell')
    capability = 'static-reference-to-int-v1' if int_callback else 'ordinary-static-reference-full-Context32-v1'
    if predicate:
        capability = 'static-reference-unbox-boolean-v1'
    return text, dict(proof, capability=capability,
        recorded_rule=original['rule'], ordinary_static_boundary=boundary,
        reference_body_Source_inverse=dict(edits=edits, whole_previous_function_inverse=True),
        recorded_contract_and_provenance_unchanged=True,
        independent_actual_Class=class_proof, new_template_inverse=pending,
        actual_three_method_PC_mapping=PCs, checked_marshal_spans=spans,
        published_body_Source_inverse=B.SOURCE_INVERSE,
        formal_boundary_Source=B.SOURCE.S.artifact(B.__file__),
        full_incoming_kind_and_pending_guard=True,
        first_Context32_preserved_through_cleanup=True,
        failure_returns_zero=True, source_rule_extended=False,
        original_Java_Code_changed=False, actual_runtime_or_machine_admission=False)
