"""Unbound original virtual getters with reference casts and a checked normal or Class query entry."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from types import SimpleNamespace
import zipfile


spec = spec_from_file_location('getter_assembly', Path(__file__).with_name('original-integer-function-assembly.py'))
BASE = module_from_spec(spec)
spec.loader.exec_module(BASE)
I, T = BASE.F, BASE.T
C, R, H, require = I.C, I.R, I.H, I.require
BOUND = I._load('normal-lambda-bound-private-source')
RULE = 'original-unbound-getter-v1'
LONG = 'Ljava/lang/Long;'
BOOLEAN = 'Ljava/lang/Boolean;'
BOXES = {'J': LONG, 'Z': BOOLEAN}
QUERY = ('java/lang/Class', 'isInterface', '()Z')
PREDICATE = 'com/google/common/base/Predicate'
EQUALS = ['equals', '(Ljava/lang/Object;)Z']


def candidate(raw, constant, handle):
    if handle['reference_kind'] != 5 or handle['interface']:
        return False
    _, nt = raw.cp[constant][1]
    descriptor = raw.text(raw.cp[nt][1][1])
    if tuple(handle[k] for k in ('owner', 'name', 'descriptor')) == QUERY:
        return descriptor == '()L' + PREDICATE + ';'
    return descriptor == I.FACTORY and handle['descriptor'] in ('()J', '()Z')


def accessible(host, target):
    a, b = host['origin'], target['origin']
    return bool(target['access'] & 1 or
                (a['loader'] == b['loader'] and a['source_id'] == b['source_id']
                 and host['name'].rpartition('/')[0] == target['name'].rpartition('/')[0]))


def predicate_default(sources, interface):
    """Guava declares apply and supplies the JDK test method by forwarding to it."""
    desc = '(Ljava/lang/Object;)Z'
    require(interface['name'] == PREDICATE and interface['access'] & 0x601 == 0x601
            and not interface['origin'].get('generated') and not interface['origin'].get('transformed'),
            'Expected original Predicate interface')
    base = sources.lookup(interface['origin']['loader'], 'java/util/function/Predicate')
    raw = sources.raw(interface)
    require(base and base['origin']['source_id'] == 'jdk:java.base'
            and raw.interfaces == [base['name']], 'Different Predicate superinterface')
    parent = C.source_member(sources, base, 'test', desc)
    forward = C.source_member(sources, interface, 'test', desc)
    impl = C.source_member(sources, interface, 'apply', desc)
    require(parent['access'] == impl['access'] == 0x401 and forward['access'] == 1 and forward['code_sha256'],
            'Wrong Predicate default or abstract declaration')
    idx = interface['method_ids'].index(forward['method'])
    code = raw.code(raw.methods[idx])['bytes']
    require(len(code) == 8 and code[:3] == b'\x2a\x2b\xb9' and code[5:] == b'\x02\x00\xac'
            and raw.member(int.from_bytes(code[3:5], 'big')) ==
            dict(owner=PREDICATE, name='apply', descriptor=desc, interface=True),
            'Expected an unmodified Predicate.test to apply forwarder')
    return forward


def ignored_methods(sources, interface, abstract):
    ignored = BOUND._object_overrides(sources, abstract)
    if interface['name'] == PREDICATE:
        forward = predicate_default(sources, interface)
        ignored.append((forward['name'], forward['descriptor']))
    return sorted(ignored)


_read, SITE_INVERSE = H.project(H.PUBLIC.instance_site, [
    ("require(reference(target_result),'boxing_result_deferred')",
     "require(target_result in BOXES and dynamic_result==BOXES[target_result], 'Exact getter result boxing required')"),
    ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
     "require(occurrences, 'Missing original getter invocation')"),
    ('source_instruction=occurrences[0],binding_label=',
     "source_instruction=occurrences[0],**({'source_instructions':occurrences} if len(occurrences)>1 else {}),binding_label="),
    ("and target_member['access']&1 and target_cls['access']&1,",
     "and target_member['access']&1 and accessible(cls,target_cls),"),
    ("require(abstract=={(name,sam)},'single_exact_erased_SAM_required')",
     "ignored=ignored_methods(sources,interface,abstract)\n"
     "    require(abstract-set(ignored)=={(name,sam)},'single_exact_erased_SAM_required')"),
    ("return dict(schema=1,rule=RULE,host=", "return dict(schema=1,rule=RULE,non_sam_methods=[list(x) for x in ignored],host=")
], dict(BOXES=BOXES, RULE=RULE, accessible=accessible, ignored_methods=ignored_methods))


def query_entry(sources, member):
    pool = sources.summary['class_literals']
    with zipfile.ZipFile(C.S.checked(pool['index'])) as archive:
        rows = [row for row in map(json.loads, archive.open('methods.jsonl')) if row['method'] == member['method']]
    require(len(rows) == 1, 'Expected a unique Class query')
    unit = rows[0].get('assembly_unit')
    require(type(unit) is int and 0 <= unit < len(pool['units'])
            and rows[0] == dict({k: member[k] for k in ('method', 'class_id', 'class_sha256', 'name',
                                                         'descriptor', 'access')}, operation=1, assembly_unit=unit),
            'Unverified Class query operation or owner')
    return rows[0]


def site(sources, host, constant):
    plan = _read(sources, host, constant)
    impl = plan['implementation']
    require(candidate(sources.raw(host), constant, impl), 'Expected unbound getter signature')
    member = plan['implementation_member']
    target = sources.classes[member['class_id']]
    require(target['access'] == sources.raw(target).access and not target['access'] & 0x600
            and all(not cls['origin'].get(k) for cls in (host, target) for k in ('generated', 'transformed')),
            'Getter requires original concrete declarations')
    plan['access_proof'] = 'original_public_member_with_checked_package_and_loader'
    plan['receiver'] = dict(id=target['id'], name=target['name'], access=target['access'], origin=target['origin'])
    if plan['factory_descriptor'] == I.FACTORY:
        # Any new receiver invalidates the proposal. The emitted code also checks the exact heap layout.
        require(not any(target['id'] in row['ancestors'] for row in sources.types.values()),
                'Getter requires virtual override selection')
        primitive = plan['implementation_result']
        result = BOXES[primitive]
        wrapper = sources.lookup(host['origin']['loader'], result[1:-1])
        require(wrapper and wrapper['origin']['source_id'] == 'jdk:java.base'
                and wrapper['origin']['loader'] == 'bootstrap' and not wrapper['origin'].get('generated')
                and wrapper['access'] == sources.raw(wrapper).access and wrapper['access'] & 17 == 17,
                'Expected original final primitive wrapper')
        box = C.source_member(sources, wrapper, 'valueOf', '(' + primitive + ')' + result)
        plan['boxing'] = dict(member=box, ordinary=I._ordinary(sources, wrapper, box, True),
                              module=H.PUBLIC.public_module_access(sources, host, wrapper),
                              constraints=H.PUBLIC.reference_loader_constraints(sources, host, wrapper, [result], 'V'))
        plan['receiver_inventory'] = sources.summary['runtime_metadata']['index']
    else:
        plan['predicate_default'] = predicate_default(sources, sources.classes[plan['interface']['class_id']])
        plan['query_native'] = query_entry(sources, member)
    require(domain(plan), 'Different virtual getter contract')
    return plan


def domain(plan):
    if plan.get('rule') != RULE:
        return False
    try:
        impl, owner = plan['implementation'], plan['receiver']
        method, call = plan['implementation_member'], plan['invocation']
        desc = 'L' + owner['name'] + ';'
        query = tuple(impl[k] for k in ('owner', 'name', 'descriptor')) == QUERY
        primitive = plan['implementation_result']
        result, sam = ('Z', 'Z') if query else (BOXES[primitive], I.OBJECT)
        ordinary = plan['ordinary_target']
        if not (plan['captures'] == [] and impl['reference_kind'] == call['reference_kind'] == 5
                and not impl['interface'] and call['receiver_source'] == 'SAM0' and call['opcode'] == 182
                and not call['declaring_owner_initialization_requested'] and not call['direct_declared_Java_body_required']
                and call['declared_arguments'] == [] and call['effective_arguments'] == [desc]
                and plan['implementation_arguments'] == plan['instantiated_arguments'] == [desc]
                and plan['instantiated_descriptor'] == '(' + desc + ')' + result
                and plan['instantiated_result'] == result and plan['sam_result'] == sam
                and plan['sam_arguments'] == [I.OBJECT] and plan['sam_descriptor'] == '(' + I.OBJECT + ')' + sam
                and plan['factory_descriptor'] == '()L' + plan['interface']['name'] + ';'
                and method['owner'] == owner['name'] and method['class_id'] == owner['id']
                and method['class_sha256'] == ordinary['class_sha256'] == owner['origin']['sha256']
                and all(impl[k] == method[k] for k in ('name', 'owner', 'descriptor'))
                and not ordinary['CallerSensitive'] and not ordinary['signature_polymorphic']
                and accessible(plan['host'], owner)):
            return False
        if query:
            return (owner['origin']['source_id'] == 'jdk:java.base' and owner['origin']['loader'] == 'bootstrap'
                    and owner['access'] & 17 == 17 and method['access'] == 0x101 and not method['code_sha256']
                    and plan['interface']['name'] == PREDICATE and plan['sam_name'] == 'apply'
                    and plan['implementation_result'] == 'Z' and plan['non_sam_methods'] == [EQUALS, ['test', '(Ljava/lang/Object;)Z']]
                    and plan['predicate_default']['owner'] == PREDICATE and bool(plan['predicate_default']['code_sha256'])
                    and plan['query_native']['method'] == method['method'] and plan['query_native']['operation'] == 1
                    and 'boxing' not in plan)
        box = plan['boxing']['member']
        return (impl['descriptor'] == '()' + primitive and method['access'] & 0x50f == 1 and bool(method['code_sha256'])
                and plan['interface']['name'] == I.FUNCTION and plan['sam_name'] == 'apply'
                and not plan['non_sam_methods'] and 'query_native' not in plan
                and plan['receiver_inventory']['digest']['sha256']
                and (box['owner'], box['name'], box['descriptor']) == (result[1:-1], 'valueOf', '(' + primitive + ')' + result)
                and box['source_id'] == 'jdk:java.base' and box['loader'] == 'bootstrap'
                and box['access'] & 0x50f == 9 and bool(box['code_sha256'])
                and plan['boxing']['constraints'] == [dict(descriptor=result, host_type_id=box['class_id'],
                                                           declaring_loader_type_id=box['class_id'])])
    except (KeyError, TypeError, AttributeError):
        return False


def instructions(plan):
    require(domain(plan), 'Invalid unbound getter')
    if 'source_instructions' in plan:
        return I.clone(R.F.SHARED.instructions, RULE=RULE)(plan)
    return [plan['source_instruction']]


instruction_origin = I.clone(R.F.SHARED.instruction_origin, instructions=instructions)


def verify_contract(sources, plan):
    require(domain(plan) and site(sources, sources.classes[plan['host']['class_id']], plan['constant']) == plan,
            'Getter or receiver set changed')
    return instructions(plan)


_write, WRITER_INVERSE = H.project(H.PUBLIC.generated_class, [
    ("elif reference(desired) and result!=desired:",
     "elif result in BOXES and desired==BOXES[result]:ref(sam,0xb8,p.member(10,desired[1:-1],'valueOf','('+result+')'+desired))\n"
     "    elif reference(desired) and result!=desired:")
], dict(BOXES=BOXES))


def generated_class(plan):
    require(domain(plan), 'Expected an original getter')
    return _write(plan)


def semantics(blob, plan, record=None):
    require(domain(plan), 'Invalid getter class contract')
    raw = C.I.Source(blob)
    name = plan['generated_name']
    require(raw.name == name and raw.parent == 'java/lang/Object' and raw.access == 0x1030
            and raw.interfaces == [plan['interface']['name']] and not raw.fields and not raw.attrs
            and [(m['name'], m['descriptor'], m['access']) for m in raw.methods] == [
                ('<init>', '()V', 0x1002), ('$capture', plan['factory_descriptor'], 0x1009),
                ('apply', plan['sam_descriptor'], 0x1011)], 'Different unbound class or method signatures')
    impl = plan['implementation']
    ctor = [('load', 0), (183, 'java/lang/Object', '<init>', '()V', False, None), (177,)]
    factory = [(187, name), (89,), (183, name, '<init>', '()V', False, None), (176,)]
    sam = [('load', 1), (192, impl['owner']), (182, impl['owner'], impl['name'], impl['descriptor'], False, None)]
    if 'boxing' in plan:
        primitive = plan['implementation_result']
        result = BOXES[primitive]
        sam.extend([(184, result[1:-1], 'valueOf', '(' + primitive + ')' + result, False, None), (176,)])
    else:
        sam.append((172,))
    require([R.V.steps(raw, m) for m in raw.methods] == [ctor, factory, sam], 'Different getter bytecode')
    if record:
        for row, decl in zip(record['methods'], raw.methods, strict=True):
            code = raw.code(decl)['bytes']
            require(row['code_length'] == len(code) and row['code_sha256'] == sha256(code).hexdigest(),
                    'Changed getter Code')
    return dict(verified=True, independent_generated_Class_semantics=True, methods=3, full_game_ready=False)


def record_semantics(record, blob):
    require(record['origin']['generated']['generator'] == RULE, 'Different generated getter rule')
    return semantics(blob, record['contract'], record)


F = SimpleNamespace(instructions=instructions, instruction_origin=instruction_origin, C=C,
                    verify_contract=verify_contract, generated_class=generated_class)
F.record = I.clone(R.F.SHARED.record, verify_contract=verify_contract, generated_class=generated_class,
                   instruction_origin=instruction_origin)
record = I.clone(R.MIRROR.record, S=F)


def normal_record(g, blob, cid, uid, fid, *, mirror_authority):
    validate = I.clone(R._normal_record, F=F, record_semantics=record_semantics, mirror_authority=mirror_authority)
    return validate(g, blob, cid, uid, fid)


def target(plan, selection, available):
    require(domain(plan), 'Unexpected getter target')
    member = plan['implementation_member']
    label = 'boom_m' + str(member['method'])
    if 'boxing' in plan:
        return dict(label=label, owner=MEMBER.selected_member(member, selection, available),
                    conversion=MEMBER.selected_member(plan['boxing']['member'], selection, available),
                    receiver_inventory=plan['receiver_inventory'], exact_layout_guard=True)
    return dict(label=label, native=installed_query(plan, selection),
                predicate_default=MEMBER.selected_member(plan['predicate_default'], selection, available))


def installed_query(plan, selection):
    require(domain(plan) and 'query_native' in plan, 'Expected a Class query')
    native = selection.get('selected_Class_core_natives', {}).get(str(plan['implementation_member']['method']))
    require(native == plan['query_native'], 'Different installed Class.isInterface query')
    return native


MEMBER = I._load('normal-lambda-mixed-after-named-runtime-source')
_body, BODY_INVERSE = H.project(T.body, [
    ("private_REF9_preserved=True,virtual_override_selection_required=False,owner_initialization_at_SAM=False,",
     "owner_initialization_at_SAM='boxing' in p,")
], {})


def lower(record, sources, raw, code):
    plan = record['contract']
    mid = record['methods'][-1]['id']
    member = plan['implementation_member']
    cid = member['class_id']
    ops = list(C.I.stream(code))
    box = plan.get('boxing')
    opcodes = [25, 192, 182, 184, 176] if box else [25, 192, 182, 172]
    require([op['opcode'] for op in ops] == opcodes and ops[0]['operand']['Local'] == 1
            and raw.class_name(ops[1]['operand']['Constant']) == member['owner']
            and sources.ty(plan['host']['origin']['loader'], plan['instantiated_arguments'][0])['id'] == cid,
            'Different unbound receiver cast')
    calls = []
    for op, expected in zip(ops[2:-1], [member, box['member']] if box else [member], strict=True):
        declaration = raw.member(op['operand']['Constant'])
        cls = sources.classes[expected['class_id']]
        require(not declaration['interface'] and declaration['owner'] == cls['name']
                and C.source_member(sources, cls, declaration['name'], declaration['descriptor']) == expected,
                'Different getter call target')
        calls.append(dict(PC=op['pc'], opcode=op['opcode'], original_member=expected,
                          label='boom_m' + str(expected['method'])))

    def pc(index):
        return T.T.pc_source(mid, ops[index]['pc'])

    cell = f'QWORD PTR [rsp+{T.STACK_BASE}]'
    text = f'''{pc(0)} mov rax,QWORD PTR [r12+8]
 mov {cell},rax
{pc(1)} mov rax,{cell}
 test rax,rax
 jz lambda_m{mid}_cast
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rax
 call boom_heap_contains
 test eax,eax
 jz lambda_m{mid}_bad
lambda_m{mid}_cast:
 mov rcx,{cell}
 lea rdx,boom_runtime_type_map
 lea r8,boom_t{cid}
 mov r9,rbx
 call boom_runtime_cast
 mov {cell},rax
{pc(2)} mov rax,{cell}
 test rax,rax
 jz lambda_m{mid}_null
'''
    if box:
        text += f''' mov rcx,rax
 lea rdx,boom_layout{cid}
 mov r8,rbx
 call boom_object_check
'''
    text += f''' mov QWORD PTR [rsp+64],rax
 mov rcx,rbx
 lea rdx,[rsp+64]
 call {calls[0]['label']}
'''
    if box:
        # Preserve the typed result across wrapper initialization.
        if member['descriptor'] == '()Z':
            text += ' and eax,1\n'
        text += f''' mov {cell},rax
{pc(3)} lea rcx,boom_class{box['member']['class_id']}
 mov rdx,rbx
 call boom_class_ensure32
 mov rax,{cell}
 mov QWORD PTR [rsp+64],rax
 mov rcx,rbx
 lea rdx,[rsp+64]
 call {calls[1]['label']}
'''
    else:
        text += ' and eax,1\n'
    text += f''' mov {cell},rax
{pc(-1)} mov rax,{cell}
 mov QWORD PTR [rsp+320],rax
'''
    return text, dict(original_calls=calls, actual_program=[dict(PC=op['pc'], opcode=op['opcode']) for op in ops],
                      full_width_long=member['descriptor'] == '()J', checked_original_receiver=True)


def body(record, sources, selection, available):
    plan = record['contract']
    binding = target(plan, selection, available)
    api = SimpleNamespace(C=C, verify_contract=verify_contract, semantics=semantics)
    text, proof = I.clone(_body, F=api, V=api, lower=lower)(record, sources)
    calls = [row['callee'] for row in proof['Context_kind_and_pending_guarded_calls']
             if row['procedure'] == 'boom_m' + str(record['methods'][-1]['id']) + '_body']
    expected = [binding['label']]
    if 'boxing' in plan:
        expected += ['boom_class_ensure32', proof['original_calls'][1]['label']]
    require(calls[-len(expected):] == expected, 'Unguarded getter or conversion')
    return text, dict(proof, binding=binding)
