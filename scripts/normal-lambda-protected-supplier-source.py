"""Bound Supplier references to protected methods declared by the lookup host.

The generated class inherits the host's runtime package and defining loader.
Its get() dispatches on the captured receiver even if the host supplies a
default implementation. This module only produces classfile inputs.
"""
import importlib.util
import re
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'protected_supplier_rules', Path(__file__).with_name('normal-lambda-initializer-source.py'))
X = importlib.util.module_from_spec(spec)
spec.loader.exec_module(X)
F = X.PUBLIC
require = F.require
RULE = 'normal-lambda-own-protected-abstract-supplier-v1'
ACCESS = 'same_host_declared_protected_abstract_inherited_runtime_package'
SUPPLIER = 'java/util/function/Supplier'
GET = '()Ljava/lang/Object;'
BOX_RULE = 'normal-lambda-own-protected-long-supplier-v1'
LONG = 'java/lang/Long'
BOX = '(J)Ljava/lang/Long;'


def concrete_long(member):
    return (member['access'] == 4 and member['descriptor'] == '()J'
            and re.fullmatch('[0-9a-f]{64}', member['code_sha256'] or '') is not None)


def check_declaration(host, owner, member, interface):
    require(host['id'] == owner['id'] == member['class_id'] and host['name'] == owner['name'] == member['owner']
            and host['origin'] == owner['origin'] and host['access'] & 0x611 == 0x401,
            'public_abstract_lookup_host_must_declare_target')
    require(((member['access'] == 0x404 and member['code_sha256'] is None) or concrete_long(member))
            and member['class_sha256'] == host['origin']['sha256']
            and member['loader'] == host['origin']['loader'] and member['source_id'] == host['origin']['source_id'],
            'protected_original_declaration_required')
    require(interface['name'] == SUPPLIER and interface['origin']['loader'] == 'bootstrap'
            and interface['origin']['source_id'] == 'jdk:java.base' and not interface['origin'].get('generated'),
            'original_bootstrap_Supplier_required')


# Keep the published public-only rule and its other eligibility checks intact.
_site, SITE_INVERSE = X.project(F.instance_site, [
    ("require(reference(target_result),'boxing_result_deferred')",
     "require(reference(target_result) or (target_result=='J' and dynamic_result=='Ljava/lang/Long;' "
     "and sam_result=='Ljava/lang/Object;'),'unsupported_bound_result')"),
    ("""require(not target_member['access']&8 and target_member['access']&1 and target_cls['access']&1,
        'public_original_declared_instance_target_required')""",
     'check_declaration(cls, target_cls, target_member, interface)'),
    ("access_proof='public_declared_instance_member_with_original_module_and_loader_identity'",
     'access_proof=ACCESS')
], dict(RULE=RULE, ACCESS=ACCESS, check_declaration=check_declaration))

_write_boxed, BOX_WRITER_INVERSE = X.project(F.generated_class, [
    ("elif reference(desired) and result!=desired:ref(sam,0xc0,p.cls(desired if desired.startswith('[') else desired[1:-1]))",
     "elif result=='J' and desired=='Ljava/lang/Long;':ref(sam,0xb8,p.member(10,'java/lang/Long','valueOf','(J)Ljava/lang/Long;'))")
], {})


def boxing_member(sources, host):
    wrapper = sources.lookup('bootstrap', LONG)
    require(wrapper and wrapper == sources.lookup(host['origin']['loader'], LONG)
            and wrapper['origin']['source_id'] == 'jdk:java.base' and not wrapper['origin'].get('generated')
            and wrapper['access'] & 0x201 == 1, 'Original public java.base Long required')
    member = F.C.source_member(sources, wrapper, 'valueOf', BOX)
    return dict(boxing_member=member,
                ordinary_boxing_target=F.ordinary_instance_target(sources, wrapper, member),
                boxing_module_access=F.public_module_access(sources, host, wrapper),
                boxing_loader_constraint=F.reference_loader_constraints(sources, host, wrapper, [], BOX[3:]))


def validate(plan):
    host, member, impl = plan['host'], plan['implementation_member'], plan['implementation']
    receiver = 'L' + host['name'] + ';'
    origin = host['origin']
    boxed = plan['implementation_result'] == 'J'
    require(plan['rule'] == (BOX_RULE if boxed else RULE) and plan['access_proof'] == ACCESS and not origin.get('generated')
            and plan['generated_name'] == host['name'] + F.MARKER + format(plan['constant'], '04x')
            and member['owner'] == host['name'] and member['class_id'] == host['class_id']
            and member['class_sha256'] == origin['sha256'] and member['loader'] == origin['loader']
            and member['source_id'] == origin['source_id']
            and ((member['access'] == 0x404 and member['code_sha256'] is None)
                 or (boxed and concrete_long(member))), 'protected_original_host_contract_changed')
    require(plan['interface']['name'] == SUPPLIER and plan['captures'] == [receiver]
            and plan['factory_descriptor'] == '(' + receiver + ')L' + SUPPLIER + ';'
            and (plan['sam_name'], plan['sam_descriptor'], plan['sam_result']) == ('get', GET, GET[2:])
            and plan['sam_arguments'] == plan['instantiated_arguments'] == []
            and plan['implementation_arguments'] == [receiver], 'single_bound_Supplier_required')
    result = plan['implementation_result']
    if boxed:
        box, ordinary = plan.get('boxing_member'), plan.get('ordinary_boxing_target')
        require(box and ordinary and box['loader'] == 'bootstrap' and box['source_id'] == 'jdk:java.base'
                and (box['owner'], box['name'], box['descriptor']) == (LONG, 'valueOf', BOX)
                and box['access'] & 0x50f == 9 and box['code_sha256']
                and ordinary['class_sha256'] == box['class_sha256']
                and ordinary['CallerSensitive'] is False and ordinary['signature_polymorphic'] is False
                and plan['instantiated_result'] == BOX[3:], 'Original Long.valueOf(long) required')
    else:
        require('boxing_member' not in plan and re.fullmatch(r'\[{0,255}L[^.;\[]+;|\[{1,255}[BCDFIJSZ]', result)
                and plan['instantiated_result'] == result, 'Exact reference or array return required')
    require(plan['instantiated_descriptor'] == '()' + plan['instantiated_result']
            and member['descriptor'] == '()' + result
            and not member['name'].startswith('<') and impl == dict(reference_kind=5, interface=False,
                owner=host['name'], name=member['name'], descriptor=member['descriptor']),
            'exact_bound_reference_result_required')
    require(plan['invocation'] == dict(reference_kind=5, opcode=0xb6, receiver_source='capture0',
                declared_arguments=[], effective_arguments=[receiver],
                declaring_owner_initialization_requested=False, direct_declared_Java_body_required=False),
            'virtual_dispatch_on_captured_host_required')


def site(sources, cls, constant):
    plan = _site(sources, cls, constant)
    if plan['implementation_result'] == 'J':
        plan.update(rule=BOX_RULE, **boxing_member(sources, cls))
    validate(plan)
    return plan


def generated_class(plan):
    validate(plan)
    if plan['rule'] == BOX_RULE:
        return _write_boxed(plan)
    return F.generated_class(plan)
