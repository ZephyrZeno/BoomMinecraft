"""Win64 assembly and hidden-class metadata for private REF5 callbacks.

A long occupies two JVM locals and a single eight-byte argument cell. The
generated constructor and SAM share an ABI2 layout with a GC reference prefix.
"""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = _load('original-private-scalar-targets')
B = F.BATCH.F
require, clone = F.require, B.clone


def _field_read(field):
    """Load the payload through the checked closure pointer in rax."""
    descriptor, offset = field['descriptor'], field['offset']
    if F.reference(descriptor) or descriptor == 'I':
        require(field['reference'] == F.reference(descriptor), 'Capture reference bit changed')
        return B._field_read(field)
    require(not field['reference'] and type(offset) is int and offset >= 0, 'Scalar capture required')
    if descriptor in ('J', 'D'):
        # Preserve the complete Java value, including NaN payloads and negative zero.
        require(field['storage_bytes'] == 8 and offset % 8 == 0, 'Aligned 64-bit capture required')
        return f' mov rax,QWORD PTR [rax+{offset}]\n'
    require(descriptor == 'Z' and field['storage_bytes'] == 1, 'Boolean byte capture required')
    return f' movzx eax,BYTE PTR [rax+{offset}]\n'


def _int_argument(plan, index, dest):
    # Captures are fields, so only the closure and SAM arguments are locals.
    # The checked profile admits references and category-1 ints here.
    args = plan['sam_arguments']
    require(type(index) is int and 1 <= index <= len(args) and args[index-1] == 'I'
            and plan['instantiated_arguments'][index-1] == 'I', 'Expected exact int SAM local')
    return f' mov eax,DWORD PTR [r12+{8*index}]\n mov {dest},rax\n'


# Preserve the original private invokevirtual stack, exception and trace checks.
_lower, LOWER_INVERSE = F.project(B.BASE.lower, B._edits(B.LOWER_INVERSE) + [
    ('if opcode in(25,42):',
     "if opcode==21:\n"
     "            text+=_int_argument(p,op['operand']['Local'],cell(len(stack)))\n"
     "            stack.append('I')\n"
     "        elif opcode in(25,42):"),
], dict(F=F, normalize_result=B.JAVA.normalize_result, _field_read=_field_read,
        _operands=B._operands, _int_argument=_int_argument))
_layout = clone(B._layout, F=F)
_body, BODY_INVERSE = F.project(B.BASE.body, [
    (before, after.replace('original_handle_kind=7', 'original_handle_kind=5')
                  .replace('int tail', 'scalar tail'))
    for before, after in B._edits(B.BODY_INVERSE)
], dict(F=F, V=F, T=SimpleNamespace(_private_template=B._template), lower=_lower, _layout=_layout))


def body(record, sources, *, selection, available_symbols):
    plan = record['contract']
    F.verify_contract(sources, plan)
    target = B.MIXED.selected_member(plan['implementation_member'], selection, available_symbols)
    text, proof = _body(record, sources)
    call, = proof['original_calls']
    require(proof['original_handle_kind'] == 5 and call['opcode'] == 182
            and call['original_member'] == target['original_member'] and call['private_non_overridable']
            and call['normal_Java_envelope'] and not call['owner_initialization'],
            'Exact private REF5 normal entry required')
    return text, dict(proof, selected_target=target, capture_layout=record['layout'])


def record_semantics(record, blob):
    plan = record['contract']
    require(record['origin']['generated']['generator'] == F.RULE and F.domain(plan) and _layout(record)
            and blob == F.generated_class(plan), 'Different private scalar class or capture layout')
    return F.semantics(blob, plan, record)


_writer = clone(B.META.BASE.record, F=F, record_layout=lambda p, fields: dict(F.capture_layout(p), fields=fields),
                verify_contract=F.verify_contract, generated_class=F.generated_class,
                instruction_origin=F.instruction_origin)
record = clone(B.META.MIRROR.record, S=SimpleNamespace(record=_writer))
_validate = clone(B.META._normal_record, F=F, record_semantics=record_semantics,
                  validate_fields=clone(B.META.validate_fields, F=F))
semantics = F.semantics


def normal_record(record, blob, cid, uid, fid, *, mirror_authority):
    return clone(_validate, mirror_authority=mirror_authority)(record, blob, cid, uid, fid)


def checked_layout(record, declarations):
    if record['contract']['rule'] != F.RULE:
        return B.checked_layout(record, declarations)
    blob = B.MIXED.A.checked(record['class_file']).read_bytes()
    record_semantics(record, blob)
    require(F.C.I.Source(blob).fields == declarations, 'Scalar fields differ from class declarations')
    return [B.SHAPES.field_shape(f['descriptor']) for f in record['layout']['fields']]
