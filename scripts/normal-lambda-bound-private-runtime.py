"""Win64 lowering and hidden Class metadata for bound private lambda factories."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


F = _load('normal-lambda-bound-private-source')
RETAINED = _load('normal-lambda-retained-runtime-source')
META = _load('normal-lambda-reference-predicate-runtime-source')
SCALAR = _load('normal-lambda-exact-primitive-assembly')
SHAPES = _load('normal-lambda-primitive-runtime-source')
MIXED = RETAINED.MIXED
JAVA = MIXED.PRIVATE_ASM
BASE = JAVA.BASE
require, clone = F.require, MIXED.clone
C = F.C


def _field_read(field):
    if field['reference']:
        require(field['storage_bytes'] == 8 and C.reference(field['descriptor']), 'Reference slot required')
        return f' mov rax,QWORD PTR [rax+{field["offset"]}]\n'
    require(field['descriptor'] == 'I' and field['storage_bytes'] == 4 and field['offset'] % 4 == 0,
            'Aligned four-byte int required')
    # The backend represents Java int with its low 32 bits in an argument cell.
    return f' mov eax,DWORD PTR [rax+{field["offset"]}]\n'


def _operands(plan, stack):
    return stack == plan['captures'] + plan['instantiated_arguments']


# Reuse the typed field writers and the actual invokevirtual decoder. Keep the
# factory, constructor and SAM on the same guarded Context32/trace frame.
_template, TEMPLATE_INVERSE = F.H.project(BASE.T._private_template, [
    (r"""else:text+=f' and eax,1\n mov BYTE PTR [r14+{field["offset"]}],al\n'""",
     "else:text+=SCALAR.field_store(field)"),
    (r"""else:text+=f' movzx eax,BYTE PTR [r14+{field["offset"]}]\n'""",
     "else:text+=SCALAR.field_load(field)"),
], dict(SCALAR=SCALAR))


def _edits(inverse):
    return [(e['before'], e['after']) for e in inverse['edits']]


_lower, LOWER_INVERSE = F.H.project(BASE.lower, _edits(JAVA.LOWER_SOURCE_INVERSE) + [
    (r""" mov rax,QWORD PTR [rax+{field["offset"]}]\n""", "{_field_read(field)}"),
    ("all(F.C.reference(t)for t in stack),'Private invocation receiver/arguments must be references'",
     "_operands(p,stack),'Private invocation operand order or type changed'"),
], dict(F=F, normalize_result=JAVA.normalize_result, _field_read=_field_read, _operands=_operands))


def _layout(record):
    expected = F.capture_layout(record['contract'])
    fields = record['layout']['fields']
    require(len(fields) == len(expected['fields']) and fields, 'Missing capture fields')
    start = fields[0]['id']
    return record['layout'] == dict(expected, fields=[dict(f, id=start+i) for i, f in enumerate(expected['fields'])])


_body, BODY_INVERSE = F.H.project(BASE.body, [
    ("""check(g['layout']==dict(abi=2,payload_bytes=8*len(fields),reference_prefix=len(fields),fields=fields),
        'All captures must occupy the exact reference prefix')
    check([f['descriptor']for f in fields]==p['captures']and all(f['offset']==8*i and f['index']==i and f['storage_bytes']==8 and f['reference']for i,f in enumerate(fields)),
        'Capture fields must retain declaration order and exact eight-byte slots')""",
     "check(_layout(g),'Exact ABI2 reference prefix, int tail and declaration order required')"),
    ('private_REF9_preserved=True', 'original_handle_kind=7,normalized_invocation_kind=5'),
], dict(F=F, V=F, T=SimpleNamespace(_private_template=_template), lower=_lower, _layout=_layout))


def body(record, sources, *, selection, available_symbols):
    plan = record['contract']
    F.verify_contract(sources, plan)
    target = MIXED.selected_member(plan['implementation_member'], selection, available_symbols)
    text, proof = _body(record, sources)
    call, = proof['original_calls']
    require(call['original_member'] == plan['implementation_member'] and call['opcode'] == 182
            and call['private_non_overridable'] and call['normal_Java_envelope']
            and not call['owner_initialization'], 'Private normal Java entry required')
    return text, dict(proof, selected_target=target, capture_layout=record['layout'])


def _record_semantics(record, blob):
    require(record['origin']['generated']['generator'] == F.RULE, 'Bound capture generator required')
    return F.semantics(blob, record['contract'], record)


_writer = clone(META.BASE.record, F=F, record_layout=lambda p, fields: dict(F.capture_layout(p), fields=fields),
                verify_contract=F.verify_contract, generated_class=F.generated_class,
                instruction_origin=F.instruction_origin)
_record = clone(META.MIRROR.record, S=SimpleNamespace(record=_writer))
_validate = clone(META._normal_record, F=F, record_semantics=_record_semantics,
                  validate_fields=clone(META.validate_fields, F=F))


def normal_record(record, blob, cid, uid, fid, *, mirror_authority):
    return clone(_validate, mirror_authority=mirror_authority)(record, blob, cid, uid, fid)


def checked_layout(record, declarations):
    if record['contract']['rule'] != F.RULE:
        return RETAINED.RETAINED.checked_layout(record, declarations)
    blob = MIXED.A.checked(record['class_file']).read_bytes()
    _record_semantics(record, blob)
    require(_layout(record) and C.I.Source(blob).fields == declarations,
            'Retained bound capture differs from the generated Class')
    return [SHAPES.field_shape(f['descriptor']) for f in record['layout']['fields']]


def _profile():
    runtime = SimpleNamespace(F=F, record=_record, normal_record=normal_record,
                              semantics=F.semantics, record_semantics=_record_semantics)

    def domain(plan):
        if isinstance(plan, dict) and plan.get('rule') == F.RULE:
            return F.domain(plan)
        return MIXED.domain(plan) and plan['implementation']['reference_kind'] == 6

    def selected(plan):
        require(domain(plan), 'Static or bound private capture rule required')
        return runtime if plan['rule'] == F.RULE else MIXED.STATIC

    site, inverse = F.H.project(MIXED.site, [
        ("kind in (5, 6), 'Only typed-static REF6 and own-private REF5 factories belong to this profile'",
         "kind in (6, 7), 'Expected static REF6 or bound private REF7'"),
        ('runtime = PRIVATE if kind == 5 else STATIC', 'runtime = PRIVATE if kind == 7 else STATIC'),
    ], dict(PRIVATE=runtime, _runtime=selected))

    def counts(records):
        bound = sum(selected(g['contract']) is runtime for g in records)
        return dict(bound_private_REF7=bound, static_REF6=len(records) - bound)

    profile = MIXED.private_module(MIXED, PRIVATE=runtime, PRIVATE_ASM=SimpleNamespace(body=body),
        site=site, site_inverse=inverse, domain=domain, _runtime=selected,
        capture_layout=lambda plan: selected(plan).F.capture_layout(plan), rule_counts=counts)
    # _members has a private scope of its own. Bind the new layout and
    # decoder here too so a retained member cannot use the REF5 profile.
    profile._members = clone(MIXED.STATIC._members, PROFILE=SimpleNamespace(domain=domain),
                             member_layout=profile.member_layout,
                             V=SimpleNamespace(C=C, I=C.I, semantics=profile.semantics))
    return profile


PROFILE = _profile()
site = PROFILE.site
instructions = PROFILE.instructions
generated_class = PROFILE.generated_class
semantics = PROFILE.semantics
propose = PROFILE.propose
namespace = PROFILE.namespace
render = PROFILE.render
members = PROFILE.members
failure_storage = PROFILE.failure_storage


def _producer():
    prior = RETAINED.RETAINED
    return clone(RETAINED._producer, MIXED=PROFILE, RETAINED=SimpleNamespace(
        named_fields=prior.named_fields, checked_layout=checked_layout))()


project_units = clone(RETAINED.project_units, _producer=_producer)
