"""A captured reference and exact int argument for an abstract interface method."""
from types import SimpleNamespace


RULE = 'original-bound-interface-int-function-v1'
INTERFACE = 'java/util/function/IntFunction'
OBJECT = 'Ljava/lang/Object;'
SIGNATURE = '(I)' + OBJECT


def candidate(symbol, impl):
    return (impl.get('reference_kind') == 9 and impl.get('interface') is True
            and impl.get('descriptor') == SIGNATURE and symbol.get('name') == 'apply'
            and symbol.get('descriptor', '').endswith(')L' + INTERFACE + ';'))


def domain(plan):
    try:
        impl, member, call = plan['implementation'], plan['implementation_member'], plan['invocation']
        receiver, = plan['captures']
        args = ['L' + impl['owner'] + ';', 'I']
        return (plan['rule'] == RULE and plan['interface']['name'] == INTERFACE
                and receiver.startswith('L') and receiver.endswith(';') and len(receiver) > 2
                and plan['factory_descriptor'] == '(' + receiver + ')L' + INTERFACE + ';'
                and plan['sam_name'] == 'apply'
                and plan['sam_descriptor'] == plan['instantiated_descriptor'] == impl['descriptor'] == SIGNATURE
                and plan['sam_arguments'] == plan['instantiated_arguments'] == call['declared_arguments'] == ['I']
                and plan['implementation_arguments'] == call['effective_arguments'] == args
                and plan['sam_result'] == plan['instantiated_result'] == plan['implementation_result'] == OBJECT
                and impl['interface'] is True and impl['reference_kind'] == call['reference_kind'] == 9
                and call['opcode'] == 185 and call['receiver_source'] == 'capture0'
                and call['direct_declared_Java_body_required'] is False
                and call['declaring_owner_initialization_requested'] is False
                and 'private_access' not in plan and 'normalized_invocation_kind' not in plan
                and member['access'] & 0x50f == 0x401 and member['code_sha256'] is None
                and not impl['name'].startswith('<')
                and all(member[k] == impl[k] for k in ('owner', 'name', 'descriptor'))
                and plan['ordinary_target']['class_sha256'] == member['class_sha256']
                and plan['ordinary_target']['CallerSensitive'] is False
                and plan['ordinary_target']['signature_polymorphic'] is False)
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def profile(instance, mixed):
    """Keep the reference-only public interface and its bytecode verifier separate."""
    require = instance.require
    project = instance.R.H.project
    old = instance.F.BASE.BASE
    read_site, _ = project(old.instance_site, [
        ("all(reference(v) for v in captures+sam_args+dynamic_args+target_args)",
         "len(captures)==1 and reference(captures[0]) and name=='apply' and interface['name']==INTERFACE"
         " and sam==dynamic==implementation['descriptor']==SIGNATURE and implementation['reference_kind']==9"),
        ("reference_loader_constraints(sources,cls,target_cls,target_args,target_result)",
         "reference_loader_constraints(sources,cls,target_cls,target_args[:1],target_result)"),
    ], dict(RULE=RULE, SIGNATURE=SIGNATURE, INTERFACE=INTERFACE))

    def read(sources, host, constant):
        plan = read_site(sources, host, constant)
        require(domain(plan), 'Expected an abstract public interface method with an exact int parameter')
        return plan

    generate, _ = project(old.generated_class, [
        ('        load(sam,i+1)', '        sam.extend([0x15,i+1])'),
    ], {})

    def generated_class(plan):
        require(domain(plan), 'Invalid bound IntFunction contract')
        return generate(plan)

    reader = mixed.private_module(old, instance_site=read, generated_class=generated_class)
    shared = mixed.private_module(instance.F.BASE, BASE=reader)
    source = mixed.private_module(instance.F, BASE=shared, record=shared.record, generated_class=generated_class)
    steps, _ = project(instance.V.steps, [
        ('elif code==25:', "elif code==21:result.append(('iload',op['operand']['Local']))\n        elif code==25:"),
    ], {})
    verify, _ = project(instance.V.semantics, [
        ("sam.append(('load',i+1))", "sam.append(('iload',i+1))"),
    ], dict(steps=steps))

    def semantics(blob, plan, record=None):
        require(domain(plan), 'Different bound IntFunction')
        return verify(blob, plan, record)

    def record_semantics(record, blob):
        require(record['origin']['generated']['generator'] == RULE, 'Different bound IntFunction origin')
        return semantics(blob, record['contract'], record)

    def normal_record(record, blob, cid, uid, fid, *, mirror_authority):
        validate = mixed.clone(instance._record, record_semantics=record_semantics, mirror_authority=mirror_authority)
        return validate(record, blob, cid, uid, fid)

    backend = mixed.private_module(instance.ASM.OLD, F=source, domain=domain,
                                   V=SimpleNamespace(S=instance.V.S, semantics=semantics))

    def body(record, sources, binding, *, selection, available_symbols):
        text, proof = backend.body(record, sources, binding, selection=selection, available_symbols=available_symbols)
        # Only the second incoming cell is a Java int. Keep the full captured reference in argv[0].
        before = (' mov rax,QWORD PTR [r14+0]\n mov QWORD PTR [rsp+64],rax\n'
                  ' mov rax,QWORD PTR [r12+8]\n mov QWORD PTR [rsp+72],rax\n')
        after = before.replace('mov rax,QWORD PTR [r12+8]', 'movsxd rax,DWORD PTR [r12+8]')
        require(text.count(before) == 1 and after not in text and binding['kind'] == 'ordinary-original-dispatch'
                and text.count(' call ' + binding['label'] + '\n') == 1, 'Different bound IntFunction ABI')
        return text.replace(before, after, 1), dict(proof, capability=RULE, signed_int_argument=True,
                                                    argument_load=dict(before=before, after=after))

    return SimpleNamespace(F=source, record=mixed.clone(instance.MIRROR.record, S=source),
                           normal_record=normal_record, semantics=semantics, record_semantics=record_semantics,
                           binding=backend.binding, body=body)
