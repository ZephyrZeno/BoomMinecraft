"""Lower exact I/Z SAM parameters through the maintained Context32 template."""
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
    text, PCs = B._all_method_PCs(g, text)
    raw = F.C.I.Source(blob); sam = raw.methods[2]; ops = list(F.C.I.stream(raw.code(sam)['bytes']))
    loads = [op for op in ops if op['opcode'] in (21, 25)]
    # All generated SAM argument locals use the noncompact typed encoding;
    # capture receivers use aload_0 and have separate checked field mappings.
    check(len(loads) == len(p['sam_arguments']), 'Every actual dynamic argument local required')
    mid = g['methods'][2]['id']; mappings = []; edits = []; before = text
    for index, (descriptor, op) in enumerate(zip(p['sam_arguments'], loads), 1):
        check(op['operand']['Local'] == index and op['opcode'] == (25 if F.C.reference(descriptor) else 21),
              'Exact generated JVM local index and typed load required')
        # Reference adaptations perform their own checked cast. Exact loads
        # include all I/Z inputs; the existing template normalizes their width.
        if descriptor != p['instantiated_arguments'][index - 1]:
            check(F.C.reference(descriptor), 'Primitive argument adaptation is forbidden')
            mappings.append(dict(PC=op['pc'],local=index,descriptor=descriptor,reference_cast=True))
            continue
        old = B.BASE.argument_load(descriptor, index * 8)
        new = B.BASE.pc_source(mid, op['pc']) + old
        check(text.count(old) == 1, 'Unique typed dynamic argument load')
        at = text.index(old); text = text[:at] + new + text[at + len(old):]
        edits.append(dict(offset=at,before=old,after=new))
        mappings.append(dict(PC=op['pc'],local=index,descriptor=descriptor,argv_offset=index * 8,
                             value_bits=64 if F.C.reference(descriptor) else 32,
                             boolean_low_bit=descriptor == 'Z'))
    restored = text
    for edit in reversed(edits):
        at = edit['offset']; check(restored[at:at + len(edit['after'])] == edit['after'], 'Typed local PC inverse')
        restored = restored[:at] + edit['before'] + restored[at + len(edit['after']):]
    check(restored == before, 'Complete maintained template inverse after typed argument PCs')
    return text, dict(proof, capability='static-exact-I-Z-SAM-reference-result-v1',
        independent_actual_Class=independent, generated_Class_SHA256=hashlib.sha256(blob).hexdigest(),
        actual_argument_loads=mappings, argument_PC_edits=edits, whole_argument_PC_inverse=True,
        checked_marshal_spans=spans, actual_three_method_PC_mapping=PCs,
        published_body_Source_inverse=B.SOURCE_INVERSE, pending_template_inverse=inverse,
        incoming_kind_and_pending_guarded=True, first_Context32_preserved_through_cleanup=True,
        target_business_Java_Code_generated=False, actual_runtime_or_machine_admission=False)
