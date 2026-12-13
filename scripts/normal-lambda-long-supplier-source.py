"""Qualify a no-capture static ()J implementation of Supplier<Long>.

Both Java calls must resolve to original Code. The adapter owns only the
generated Class. It has no knowledge of a particular application's method,
constant-pool index, default value or expiry policy.
"""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'supplier_preserved_runtime', Path(__file__).with_name('normal-lambda-mixed-after-named-runtime-source.py'))
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
S = M.STATIC
OLD, C, V = S.F, M.C, S.V
H, E, require = OLD.H, OLD.E, C.require

RULE = 'normal-lambda-static-long-supplier-v1'
SUPPLIER = 'java/util/function/Supplier'
LONG = 'java/lang/Long'
VALUE_OF = '(J)Ljava/lang/Long;'

# Keep the original metafactory, type, access, SAM inventory, Code and
# occurrence checks. Only the one result conversion below is admitted.
_read_site, SITE_INVERSE = H.project(C.site, [
    ("require(reference(target_result),'boxing_result_deferred')",
     "require(not captures and not sam_args and target_result=='J' and "
     "dynamic_result=='Ljava/lang/Long;' and sam_result=='Ljava/lang/Object;',"
     "'Exact no-argument J to Long to Object required')"),
], dict(RULE=RULE))

_write, WRITER_INVERSE = H.project(C.generated_class, [
    ("elif reference(desired) and result!=desired:ref(sam,0xc0,p.cls(desired if desired.startswith('[') else desired[1:-1]))",
     "elif result=='J' and desired=='Ljava/lang/Long;':ref(sam,0xb8,p.member(10,'java/lang/Long','valueOf','(J)Ljava/lang/Long;'))"),
], {})

# The independent reader checks CP member references, including Methodref vs
# InterfaceMethodref, rather than comparing with bytes from the serializer.
_verify, READER_INVERSE = H.project(V.semantics, [
    ("elif C.reference(wanted)and returned!=wanted:sam.append((192,wanted if wanted.startswith('[')else wanted[1:-1]))",
     "elif returned=='J' and wanted=='Ljava/lang/Long;':sam.append((184,'java/lang/Long','valueOf','(J)Ljava/lang/Long;',False,None))"),
], {})


def original_base(sources, host, name):
    cls = sources.lookup('bootstrap', name)
    require(cls is not None and cls['name'] == name and cls['origin']['loader'] == 'bootstrap'
            and cls['origin']['source_id'] == 'jdk:java.base' and not cls['origin'].get('generated')
            and cls['access'] & 1 and sources.lookup(host['origin']['loader'], name) == cls,
            'Original public java.base Class with identical loader resolution required')
    return cls


def boxed_domain(plan):
    try:
        impl, member, box = plan['implementation'], plan['implementation_member'], plan['boxing_member']
        return (plan['rule'] == RULE and plan['factory_descriptor'] == '()Ljava/util/function/Supplier;'
                and plan['interface']['name'] == SUPPLIER and plan['sam_name'] == 'get'
                and plan['sam_descriptor'] == '()Ljava/lang/Object;' and plan['sam_result'] == 'Ljava/lang/Object;'
                and plan['instantiated_descriptor'] == '()Ljava/lang/Long;'
                and plan['instantiated_result'] == 'Ljava/lang/Long;' and plan['implementation_result'] == 'J'
                and plan['captures'] == plan['sam_arguments'] == plan['instantiated_arguments']
                == plan['implementation_arguments'] == [] and 'source_instructions' not in plan
                and impl['reference_kind'] == 6 and impl['interface'] is False
                and impl['descriptor'] == member['descriptor'] == '()J'
                and impl['name'] == member['name'] and impl['owner'] == member['owner'] == plan['host']['name']
                and member['class_id'] == plan['host']['class_id'] and member['access'] & 0x508 == 8
                and bool(member['code_sha256']) and plan['access_proof'] == 'same_original_lookup_host'
                and (box['loader'], box['source_id'], box['owner'], box['name'], box['descriptor'])
                == ('bootstrap', 'jdk:java.base', LONG, 'valueOf', VALUE_OF)
                and box['access'] & 0x50f == 9 and bool(box['code_sha256'])
                and all(plan[key]['CallerSensitive'] is False and plan[key]['signature_polymorphic'] is False
                        for key in ('ordinary_target', 'ordinary_boxing_target')))
    except (KeyError, TypeError):
        return False


def domain(plan):
    if not isinstance(plan, dict):
        return False
    if plan.get('rule') == RULE:
        return boxed_domain(plan)
    return 'boxing_member' not in plan and OLD.domain(plan)


def site(sources, host, constant):
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp) and raw.cp[constant]
            and raw.cp[constant][0] == 18, 'Original InvokeDynamic constant required')
    bootstrap, _ = raw.cp[constant][1]
    _, args = raw.bootstraps[bootstrap]
    require(len(args) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] for i in args)
            and tuple(raw.cp[i][0] for i in args) == (16, 15, 16), 'Standard metafactory arguments required')
    impl = C.handle(raw, args[1])
    if impl['descriptor'] != '()J' or C.method_type(raw, args[2]) != '()Ljava/lang/Long;':
        return OLD.site(sources, host, constant)
    plan = _read_site(sources, host, constant)
    interface = original_base(sources, host, SUPPLIER)
    wrapper = original_base(sources, host, LONG)
    original_base(sources, host, 'java/lang/Object')
    require(plan['interface']['class_id'] == interface['id'] and not wrapper['access'] & 0x200
            and plan['implementation_member']['class_id'] == host['id'], 'Exact Supplier, Long and host required')
    target = E.ordinary_static_boundary(sources, host, host, plan['implementation_member'], interface, [], 'J')
    member = C.source_member(sources, wrapper, 'valueOf', VALUE_OF)
    plan.update(target, boxing_member=member,
                ordinary_boxing_target=E.INSTANCE.ordinary_instance_target(sources, wrapper, member),
                boxing_module_access=E.INSTANCE.public_module_access(sources, host, wrapper),
                boxing_loader_constraint=E.INSTANCE.reference_loader_constraints(
                    sources, host, wrapper, [], 'Ljava/lang/Long;'))
    require(boxed_domain(plan), 'Exact static Supplier<Long> result conversion required')
    return plan


instructions, instruction_origin, capture_layout = OLD.instructions, OLD.instruction_origin, OLD.capture_layout


def verify_contract(sources, plan):
    if plan['rule'] != RULE:
        return OLD.verify_contract(sources, plan)
    host = sources.classes[plan['host']['class_id']]
    require(boxed_domain(plan) and site(sources, host, plan['constant']) == plan,
            'Complete original Supplier and Long.valueOf contract differs')
    require(instructions(plan) == V.X.occurrences(sources, host, plan['constant']),
            'All original factory occurrences required')
    return True


def generated_class(plan):
    if plan['rule'] != RULE:
        return OLD.generated_class(plan)
    require(boxed_domain(plan), 'Qualified boxed Supplier required')
    return _write(plan)


def semantics(blob, plan, record=None):
    if plan['rule'] != RULE:
        return S.semantics(blob, plan, record)
    require(boxed_domain(plan), 'Qualified boxed Supplier required')
    proof = _verify(blob, plan, record)
    raw = C.I.Source(blob)
    for method, locals_ in zip(raw.methods, (1, 0, 1), strict=True):
        frame = raw.code(method)
        require([name for name, _ in method['attrs']] == ['Code'] and not frame['handlers']
                and frame['max_stack'] >= (1 if method['name'] == '<init>' else 2)
                and frame['max_locals'] == locals_, 'Exact generated method frame and no handlers required')
    code = raw.code(raw.methods[2])
    ops = list(C.I.stream(code['bytes']))
    require([(op['pc'], op['opcode']) for op in ops] == [(0, 184), (3, 184), (6, 176)]
            and all(raw.cp[op['operand']['Constant']][0] == 10 for op in ops[:2]),
            'Two static Methodrefs and an object return required')
    return dict(proof, target_PC=0, boxing_PC=3, return_PC=6, argument_slots=2)
