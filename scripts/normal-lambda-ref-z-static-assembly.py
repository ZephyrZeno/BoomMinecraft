"""Pure additive static Lambda lowerer: ref/Z captures, reference SAM/results.

Eligibility and all Class bytes come from the unchanged exact-primitive Source
API. The old machine domains delegate byte-for-byte to their published renderer.
The new domain reuses its generic field/argv/normal-entry template and actual
Class PC mapper, adding full pending boundaries only to the newly rendered TU.
No IDs, files, assembler, VM, business Java method body or runtime state are made.
"""
import hashlib
import importlib.util
import inspect
from pathlib import Path
import re
import sys


def installed_root():
    for path in Path(__file__).resolve().parents:
        if (path / 'Cargo.toml').is_file() and (path / 'scripts/normal-lambda-exact-primitive-assembly.py').is_file():
            return path
    raise ValueError('Installed original Lambda backend root unavailable')


ROOT = installed_root()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


BASE = load('ref_z_static_published_primitive_backend', ROOT / 'scripts/normal-lambda-exact-primitive-assembly.py')
SOURCE = load('ref_z_static_unchanged_Source_contract', ROOT / 'scripts/normal-lambda-exact-primitive-source.py')
VERIFY = load('ref_z_static_independent_Class_semantics', ROOT / 'scripts/verify-normal-lambda-exact-primitive-source.py')
check, reference = BASE.check, BASE.reference


def domain(plan):
    """A descriptor family, independent of caller/CP/UID or business method name."""
    return (plan.get('rule') == BASE.RULE and plan['implementation']['reference_kind'] == 6 and
        bool(plan['captures']) and any(t == 'Z' for t in plan['captures']) and
        all(reference(t) or t == 'Z' for t in plan['captures']) and
        all(reference(t) for t in plan['sam_arguments'] + plan['instantiated_arguments']) and
        all(reference(plan[k]) for k in ('sam_result', 'instantiated_result', 'implementation_result')))


def marshal_bounds(plan):
    """Call argv64..191 contains at most16 cells, before cleanup scratch192."""
    captures = len(plan['captures'])
    arguments = len(plan['sam_arguments'])
    check(captures <= 15 and 1 + captures <= 16, 'Factory constructor receiver+captures must fit16 QWORD cells')
    check(arguments == len(plan['instantiated_arguments']) and captures + arguments <= 16,
          'SAM capture+argument marshal must fit16 QWORD cells')
    return dict(factory_constructor_cells=1 + captures, SAM_target_cells=captures + arguments,
                argv_end_exclusive=64 + 8 * max(1 + captures, captures + arguments))


_original = inspect.getsource(BASE.primitive_body)
_guard = """check(all(reference(t) or t=='I' for t in plan['captures']) and plan['sam_arguments']==plan['instantiated_arguments']==['I']
        and plan['sam_result']==plan['instantiated_result']==plan['implementation_result']=='Z',
        'Active machine capability is reference/int captures and exact SAM(I)Z; other primitive writer shapes remain source-only')"""
_new_guard = "check(_ref_z_domain(plan),'New domain requires ref/Z captures and reference SAM/instantiated/results')"
_template_call = 'text=_primitive_template(g,sources)'
_new_template_call = 'text=_ref_z_template(g,sources)'
check(_original.count(_guard) == _original.count(_template_call) == 1, 'Exact published primitive body seams')
_projected = _original.replace(_guard, _new_guard, 1).replace(_template_call, _new_template_call, 1)
check(_projected.replace(_new_template_call, _template_call, 1).replace(_new_guard, _guard, 1) == _original,
      'Complete original primitive-body function inverse')
SOURCE_INVERSE = dict(original_file=str(Path(BASE.__file__).resolve()),
    original_function_SHA256=hashlib.sha256(_original.encode()).hexdigest(),
    projected_function_SHA256=hashlib.sha256(_projected.encode()).hexdigest(),
    complete_original_function_inverse=True,
    edits=[dict(before=_guard, after=_new_guard), dict(before=_template_call, after=_new_template_call)],
    old_field_argv_cast_PC_layout_normal_call_and_Class_checks_unchanged=True)


def _cleanup(method):
    n = method['id']
    # 192..223 holds an error-only Context32 snapshot; 224 is its flag.
    # It lies beyond the at-most16 QWORD call argv64..191 and before Trace256.
    save = ''.join(f' mov r10,QWORD PTR [rbx+{i}]\n mov QWORD PTR [rsp+{192+i}],r10\n' for i in (0, 8, 16, 24))
    restore = ''.join(f' mov r10,QWORD PTR [rsp+{192+i}]\n mov QWORD PTR [rbx+{i}],r10\n' for i in (0, 8, 16, 24))
    return f''' mov DWORD PTR [rsp+224],0
 cmp DWORD PTR [rbx],0
 jne lambda_m{n}_save_first
 cmp QWORD PTR [rbx+16],0
 je lambda_m{n}_leave_trace
lambda_m{n}_save_first:
 mov DWORD PTR [rsp+224],1
{save}lambda_m{n}_leave_trace:
 lea rcx,boom_trace_pool
 lea rdx,[rsp+256]
 mov r8,rbx
 call boom_trace_leave
 cmp DWORD PTR [rsp+224],0
 je lambda_m{n}_leave_checked
{restore}lambda_m{n}_leave_checked:
 dec DWORD PTR [rbx+12]
 cmp DWORD PTR [rbx],0
 jne lambda_m{n}_leave_failed
 cmp QWORD PTR [rbx+16],0
 je lambda_m{n}_exit
lambda_m{n}_leave_failed:
 mov QWORD PTR [rsp+320],0
 jmp lambda_m{n}_exit
'''


def _pending_template(g, sources):
    original = BASE._primitive_template(g, sources)
    edits = []
    methods = {m['name']: m for m in g['methods']}
    def replace_once(text, before, after, role):
        check(text.count(before) == 1, 'Unique generated-template seam: ' + role)
        offset = text.index(before)
        edits.append(dict(offset=offset, before=before, after=after, role=role))
        return text[:offset] + after + text[offset + len(before):]
    text = original
    init = f'boom_lambda_initialize{g["type_id"]}'
    before = ' mov rbx,rcx\n lea rcx,boom_class'
    after = (f' mov rbx,rcx\n test rbx,rbx\n jz {init}_null\n cmp DWORD PTR [rbx],0\n jne {init}_done\n'
             f' cmp QWORD PTR [rbx+16],0\n jne {init}_done\n lea rcx,boom_class')
    text = replace_once(text, before, after, 'initializer incoming Context')
    before = f'{init}_done:\n mov eax,DWORD PTR [rbx]\n add rsp,32\n pop rbx\n ret\n'
    after = (f'{init}_done:\n mov eax,DWORD PTR [rbx]\n test eax,eax\n jnz {init}_return\n'
             f' cmp QWORD PTR [rbx+16],0\n setne al\n jmp {init}_return\n'
             f'{init}_null:\n mov eax,1\n{init}_return:\n add rsp,32\n pop rbx\n ret\n')
    text = replace_once(text, before, after, 'initializer return reports pending-only failure')
    for method in g['methods']:
        n = method['id']
        before = f' cmp DWORD PTR [rbx],0\n jne lambda_m{n}_exit\n cmp DWORD PTR [rbx+12],128\n'
        after = (f' cmp DWORD PTR [rbx],0\n jne lambda_m{n}_exit\n cmp QWORD PTR [rbx+16],0\n'
                 f' jne lambda_m{n}_exit\n cmp DWORD PTR [rbx+12],128\n')
        text = replace_once(text, before, after, 'unentered method incoming pending')
        before = (f' lea rcx,boom_trace_pool\n lea rdx,[rsp+256]\n mov r8,rbx\n call boom_trace_leave\n'
                  f' dec DWORD PTR [rbx+12]\n jmp lambda_m{n}_exit\n')
        text = replace_once(text, before, _cleanup(method), 'balanced leave and first-error Context32')
    # Add guards at exact call boundaries inside the initializer or a generated
    # Java frame. Predicate heap_contains receives no Context. Trace leave has
    # its separate one-time cleanup protocol above.
    lines = text.splitlines(keepends=True)
    add = []
    active = None
    guarded = []
    known = {'boom_trace_enter', 'boom_object_check', 'boom_runtime_cast', 'boom_class_ensure32', 'boom_object_new'}
    method_names = {f'boom_m{m["id"]}_body': m['id'] for m in g['methods']}
    for index, line in enumerate(lines):
        name = line.split(' ', 1)[0]
        if ' PROC ' in line and (name == init or name in method_names):
            active = name
        stripped = line.strip()
        if active is not None and stripped.startswith('call '):
            callee = stripped[5:]
            if callee not in ('boom_heap_contains', 'boom_trace_leave'):
                check(callee in known or re.fullmatch(r'boom_m[0-9]+', callee), 'Every new Context-taking call classified')
                target = init + '_done' if active == init else f'lambda_m{method_names[active]}_throw'
                guard = f' cmp DWORD PTR [rbx],0\n jne {target}\n cmp QWORD PTR [rbx+16],0\n jne {target}\n'
                add.append((index, line, line + guard, callee, active))
        if active is not None and stripped == active + ' ENDP':
            active = None
    for index, before, after, callee, frame in reversed(add):
        offset = sum(len(line) for line in lines[:index])
        check(text[offset:offset + len(before)] == before, 'Exact post-call guard offset')
        edits.append(dict(offset=offset, before=before, after=after, role='post-call full Context', callee=callee, frame=frame))
        text = text[:offset] + after + text[offset + len(before):]
        guarded.append(dict(frame=frame, callee=callee))
    restored = text
    for edit in reversed(edits):
        at = edit['offset']
        check(restored[at:at + len(edit['after'])] == edit['after'], 'Generated template inverse offset')
        restored = restored[:at] + edit['before'] + restored[at + len(edit['after']):]
    check(restored == original, 'Whole template inverse to published generic renderer')
    return text, dict(complete_template_inverse=True,
        original_template_SHA256=hashlib.sha256(original.encode()).hexdigest(),
        pending_template_SHA256=hashlib.sha256(text.encode()).hexdigest(), edits=edits,
        guarded_calls=list(reversed(guarded)), full_QWORD_pending=True,
        first_Context32_preserved_except_own_depth_decrement=True,
        scratch_Context32_offset=192, scratch_error_flag_offset=224, call_argv_span=[64, 192], Trace_offset=256,
        FRAME_bytes_unchanged=352, existing_business_Java_Code_modified=False)


def _all_method_PCs(g, text):
    """Stamp stores/loads/returns after the reused actual-SAM call/cast mapper.

    Applying this last avoids collisions between an actual return PC and the
    old template's synthetic invocation PC for other legal capture counts.
    """
    original = text
    raw = SOURCE.I.Source(Path(g['class_file']['path']).read_bytes())
    methods = {m['name']: m for m in g['methods']}
    parsed = {m['name']: m for m in raw.methods}
    facts = {}
    edits = []
    def change(before, after, role):
        nonlocal text
        check(text.count(before) == 1, 'Unique actual generated-method PC seam: ' + role)
        at = text.index(before)
        edits.append(dict(offset=at, before=before, after=after, role=role))
        text = text[:at] + after + text[at + len(before):]
    for name in ('<init>', '$capture', g['contract']['sam_name']):
        method, declaration = methods[name], parsed[name]
        ops = list(SOURCE.I.stream(raw.code(declaration)['bytes']))
        mid = method['id']
        facts[name] = dict(UID=mid, Code_SHA256=method['code_sha256'],
            calls=[dict(PC=o['pc'], opcode=o['opcode'], member=raw.member(o['operand']['Constant']))
                   for o in ops if o['opcode'] in (182, 183, 184, 185)], return_PC=ops[-1]['pc'])
        if name == g['contract']['sam_name'] and g['contract']['sam_result'] == 'J':
            check(method['descriptor'] in ('(J)J', '()J') and ops[-1]['opcode'] == 173,
                  'Expected an exact long return')
        elif name == g['contract']['sam_name'] and g['contract']['sam_result'] == 'Z':
            check(method['descriptor'] == declaration['descriptor'] == g['contract']['sam_descriptor']
                  and method['descriptor'].endswith(')Z') and ops[-1]['opcode'] == 172,
                  'Expected an exact boolean SAM with ireturn')
        elif name == g['contract']['sam_name'] and g['contract']['sam_result'] == 'I':
            comparator = (name == 'compare' and g['contract']['interface']['name'] == 'java/util/Comparator'
                          and method['descriptor'] == '(Ljava/lang/Object;Ljava/lang/Object;)I')
            supplier = (name == 'getAsInt' and g['contract']['interface']['name'] == 'java/util/function/IntSupplier'
                        and method['descriptor'] == '()I')
            check((comparator or supplier or method['descriptor'] == '(Ljava/lang/Object;)I')
                  and method['descriptor'] == declaration['descriptor'] == g['contract']['sam_descriptor']
                  and ops[-1]['opcode'] == 172, 'Expected the original descriptor and an exact int return')
        elif name == g['contract']['sam_name'] and g['contract']['sam_result'] == 'V':
            check(method['descriptor'].endswith(')V') and ops[-1]['opcode'] == 177,
                  'Expected a void SAM return')
        else:
            check(ops[-1]['opcode'] == (177 if name == '<init>' else 176), 'Actual reference/void return opcode')
        tail = f' jmp lambda_m{mid}_done\n'
        change(tail, BASE.pc_source(mid, ops[-1]['pc']) + tail, name + ' actual return')
        if name == '<init>':
            calls = [o for o in ops if o['opcode'] == 183]
            check(len(calls) == 1 and calls[0]['pc'] == 1 and BASE.pc_source(mid, 1) in text, 'Actual Object constructor PC')
            fields = [o for o in ops if o['opcode'] == 181]
            check(len(fields) == len(g['layout']['fields']), 'All actual constructor capture stores')
            for field, op in zip(g['layout']['fields'], fields):
                store = BASE.field_store(field)
                change(store, BASE.pc_source(mid, op['pc']) + store, 'actual capture store ' + field['name'])
        elif name == '$capture':
            calls = [o for o in ops if o['opcode'] == 183]
            check(len(calls) == 1 and ops[0]['opcode'] == 187, 'Actual allocation/constructor factory')
            before = BASE.pc_source(mid, 4 + 2 * len(g['layout']['fields']))
            after = BASE.pc_source(mid, calls[0]['pc'])
            if before != after:
                change(before, after, 'actual generated constructor call')
            else:
                check(text.count(before) == 1, 'Actual factory constructor PC equals published formula')
            facts[name]['allocation_PC'] = ops[0]['pc']
        else:
            fields = [o for o in ops if o['opcode'] == 180]
            check(len(fields) == len(g['layout']['fields']), 'All actual SAM capture loads')
            for field, op in zip(g['layout']['fields'], fields):
                load = BASE.field_load(field)
                change(load, BASE.pc_source(mid, op['pc']) + load, 'actual SAM capture load ' + field['name'])
    restored = text
    for edit in reversed(edits):
        at = edit['offset']
        check(restored[at:at + len(edit['after'])] == edit['after'], 'Actual-method PC inverse seam')
        restored = restored[:at] + edit['before'] + restored[at + len(edit['after']):]
    check(restored == original, 'Complete actual-method PC inverse')
    return text, dict(verified=True, methods=facts, edits=edits, whole_PC_inverse=True,
        source='Actual generated Class Code; no compact-local encoding assumed')


def body(g, sources, binding=None):
    plan = g['contract']
    if not domain(plan):
        return BASE.body(g, sources, binding)
    spans = marshal_bounds(plan)
    check(binding is None, 'Static target uses original normal entry, never a virtual replacement binding')
    actual = SOURCE.primitive_site(sources, sources.classes[plan['host']['class_id']], plan['constant'])
    check(actual == plan, 'Exact original eligibility/loader/module/annotation/Code contract replay')
    obj = sources.lookup('bootstrap', 'java/lang/Object')
    check(g['object_constructor'] == SOURCE.source_member(sources, obj, '<init>', '()V'), 'Exact original Object constructor normal entry')
    path = Path(g['class_file']['path'])
    blob = path.read_bytes()
    check(len(blob) == g['class_file']['digest']['size'] and hashlib.sha256(blob).hexdigest() == g['class_file']['digest']['sha256'], 'Exact input generated Class')
    class_proof = VERIFY.semantics(blob, plan, g)
    template, inverse = _pending_template(g, sources)
    def template_once(record, inputs):
        check(record is g and inputs is sources, 'Only this reverified source record')
        return template
    scope = dict(BASE.__dict__, _ref_z_domain=domain, _ref_z_template=template_once)
    exec(compile(_projected, str(Path(__file__).resolve()), 'exec'), scope)
    text, proof = scope['primitive_body'](g, sources)
    text, PCs = _all_method_PCs(g, text)
    return text, dict(proof, capability='static-ref-Z-capture-reference-SAM-result-v1',
        published_body_Source_inverse=SOURCE_INVERSE, new_template_inverse=inverse, independent_actual_Class=class_proof,
        actual_three_method_PC_mapping=PCs,
        source_rule_extended=False, old_machine_domains_delegated_unchanged=True,
        checked_marshal_spans=spans,
        exact_original_static_normal_entry=True, original_static_access=plan['implementation_member']['access'], no_REF7_normalization=True,
        complete_original_implementation_and_nested_calls_unchanged=True,
        new_boundaries_do_not_expand_old_nested_Java_or_Unsafe_pending_contracts=True,
        original_class_ensure_internal_kind_only_publication_protocol_unchanged=True,
        new_frame_pending_only_failure_returns_zero=True, actual_runtime_or_machine_admission=False)
