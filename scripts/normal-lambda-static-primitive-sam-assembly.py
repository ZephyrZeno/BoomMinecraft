"""Lower typed static callbacks through the maintained Context32 template."""
from pathlib import Path
import importlib.util, hashlib

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


F = load('primitive_SAM_original_source', 'normal-lambda-static-primitive-sam-source.py')
B = load('primitive_SAM_Context_template', 'normal-lambda-ref-z-static-assembly.py')
OLD = load('primitive_SAM_preserved_renderers', 'normal-lambda-static-module-cohort-assembly.py')
check = F.require

# Keep the int return opcode and descriptor checks in the common PC mapper.
# Only this profile can supply the verified shared primitive contract.
_typed_PCs, TYPED_PC_INVERSE = F.H.project(B._all_method_PCs, [
    ("check((comparator or supplier or", "check((shared_int_callback(g['contract']) or comparator or supplier or")
], dict(shared_int_callback=F.shared_int_callback))


def _argument_offset(text, mid, load):
    """Only the SAM owns the argument PC. Its constructor may use the same argv slot."""
    start, end = f'boom_m{mid}_body PROC FRAME\n', f'boom_m{mid}_body ENDP\n'
    check(text.count(start) == text.count(end) == 1, 'Unique SAM procedure required')
    first, last = text.index(start) + len(start), text.index(end)
    check(text.count(load, first, last) == 1, 'Unique typed dynamic argument load in SAM')
    return text.index(load, first, last)


def body(g, sources):
    p = g['contract']
    if not F.primitive_sam_domain(p):
        return OLD.body(g, sources)
    F.verify_contract(sources, p)
    blob = B.SOURCE.S.checked(g['class_file']).read_bytes()
    independent = B.VERIFY.semantics(blob, p, g)
    obj = sources.lookup('bootstrap', 'java/lang/Object')
    check(g['object_constructor'] == B.SOURCE.source_member(sources, obj, '<init>', '()V'),
          'Original Object constructor normal entry required')
    spans = B.marshal_bounds(p)
    template, inverse = B._pending_template(g, sources)

    def template_once(record, inputs):
        check(record is g and inputs is sources, 'Only this source-checked generated Class')
        return template

    scope = dict(B.BASE.__dict__, _ref_z_domain=F.primitive_sam_domain, _ref_z_template=template_once)
    exec(compile(B._projected, str(Path(__file__).resolve()), 'exec'), scope)
    text, proof = scope['primitive_body'](g, sources)
    text, PCs = _typed_PCs(g, text)
    raw = F.C.I.Source(blob); sam = raw.methods[2]; ops = list(F.C.I.stream(raw.code(sam)['bytes']))
    unary = F.OLD.F.long_unary(p)
    loads = [op for op in ops if op['opcode'] in (21, 22, 24, 25)]
    # All generated SAM argument locals use the noncompact typed encoding;
    # capture receivers use aload_0 and have separate checked field mappings.
    check(len(loads) == len(p['sam_arguments']), 'Every actual dynamic argument local required')
    mid = g['methods'][2]['id']; mappings = []; edits = []; before = text
    # The receiver occupies local zero. Longs and doubles use two locals and one argv cell.
    local = 1
    for index, (descriptor, op) in enumerate(zip(p['sam_arguments'], loads), 1):
        slot = local
        local += 2 if descriptor in ('J', 'D') else 1
        check(op['operand']['Local'] == slot and op['opcode'] == F.E.load_opcode(descriptor),
              'Exact generated JVM local index and typed load required')
        # Reference adaptations perform their own checked cast. Exact loads
        # include all I/Z inputs; the existing template normalizes their width.
        if descriptor != p['instantiated_arguments'][index - 1]:
            check(F.C.reference(descriptor), 'Primitive argument adaptation is forbidden')
            mappings.append(dict(PC=op['pc'],local=slot,descriptor=descriptor,reference_cast=True))
            continue
        old = B.BASE.argument_load(descriptor, index * 8)
        new = B.BASE.pc_source(mid, op['pc']) + old
        at = _argument_offset(text, mid, old)
        text = text[:at] + new + text[at + len(old):]
        edits.append(dict(offset=at,before=old,after=new))
        mappings.append(dict(PC=op['pc'],local=slot,descriptor=descriptor,argv_offset=index * 8,
                             value_bits=64 if F.C.reference(descriptor) or descriptor in ('J', 'D') else 32,
                             boolean_low_bit=descriptor == 'Z'))
    check(raw.code(sam)['max_locals'] == local, 'Different generated JVM local span')
    restored = text
    for edit in reversed(edits):
        at = edit['offset']; check(restored[at:at + len(edit['after'])] == edit['after'], 'Typed local PC inverse')
        restored = restored[:at] + edit['before'] + restored[at + len(edit['after']):]
    check(restored == before, 'Complete maintained template inverse after typed argument PCs')
    capability = 'static-exact-long-unary-v1' if unary else 'static-exact-I-Z-SAM-reference-result-v1'
    callback = F.exact_callback(p) or F.long_function(p) or F.shared_int_callback(p)
    if callback:
        capability = 'static-exact-' + p['interface']['name'].split('/')[-1] + '-v1'
    if p['sam_result'] == 'Z' or callback:
        check(callback or F.exact_predicate(p), 'Expected a checked static predicate or supplier')
        target = p['implementation_member']['method']
        # Preserve the full reference or normalize the exact scalar only on success.
        returned = (f' call boom_m{target}\n cmp DWORD PTR [rbx],0\n jne lambda_m{mid}_throw\n'
                    f' cmp QWORD PTR [rbx+16],0\n jne lambda_m{mid}_throw\n'
                    f' cmp DWORD PTR [rbx],0\n jne lambda_m{mid}_throw\n'
                    + {'Z': ' and eax,1\n', 'I': ' mov eax,eax\n', 'Ljava/lang/Object;': ''}[p['sam_result']]
                    + ' mov QWORD PTR [rsp+320],rax\n')
        check(text.count(returned) == 1, 'Expected guarded exact callback return')
        if not callback:
            capability = 'static-exact-I-Z-predicate-v1'
    if p['sam_result'] == 'V':
        if F.exact_void_consumer(p):
            capability = 'static-exact-captured-void-consumer-v1'
        else:
            check(F.OLD.F.interface_initializer_action(p), 'Unqualified void callback')
            capability = 'static-interface-initializer-action-v1'
    return text, dict(proof, capability=capability,
        independent_actual_Class=independent, generated_Class_SHA256=hashlib.sha256(blob).hexdigest(),
        actual_argument_loads=mappings, argument_PC_edits=edits, whole_argument_PC_inverse=True,
        checked_marshal_spans=spans, actual_three_method_PC_mapping=PCs, typed_PC_inverse=TYPED_PC_INVERSE,
        published_body_Source_inverse=B.SOURCE_INVERSE, pending_template_inverse=inverse,
        incoming_kind_and_pending_guarded=True, first_Context32_preserved_through_cleanup=True,
        target_business_Java_Code_generated=False, actual_runtime_or_machine_admission=False)
