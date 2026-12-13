"""Bound Supplier references to protected abstract methods declared by the lookup host.

The generated class inherits the host's runtime package and defining loader.
Its get() must dispatch on the captured receiver. There is no body to call on
the abstract declaring class. This module only produces classfile inputs.
"""
import importlib.util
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


def check_declaration(host, owner, member, interface):
    require(host['id'] == owner['id'] == member['class_id'] and host['name'] == owner['name'] == member['owner']
            and host['origin'] == owner['origin'] and host['access'] & 0x611 == 0x401,
            'public_abstract_lookup_host_must_declare_target')
    require(member['access'] == 0x404 and member['code_sha256'] is None
            and member['class_sha256'] == host['origin']['sha256']
            and member['loader'] == host['origin']['loader'] and member['source_id'] == host['origin']['source_id'],
            'protected_abstract_original_declaration_required')
    require(interface['name'] == SUPPLIER and interface['origin']['loader'] == 'bootstrap'
            and interface['origin']['source_id'] == 'jdk:java.base' and not interface['origin'].get('generated'),
            'original_bootstrap_Supplier_required')


# Keep the published public-only rule and its other eligibility checks intact.
_site, SITE_INVERSE = X.project(F.instance_site, [
    ("""require(not target_member['access']&8 and target_member['access']&1 and target_cls['access']&1,
        'public_original_declared_instance_target_required')""",
     'check_declaration(cls, target_cls, target_member, interface)'),
    ("access_proof='public_declared_instance_member_with_original_module_and_loader_identity'",
     'access_proof=ACCESS')
], dict(RULE=RULE, ACCESS=ACCESS, check_declaration=check_declaration))


def validate(plan):
    host, member, impl = plan['host'], plan['implementation_member'], plan['implementation']
    receiver = 'L' + host['name'] + ';'
    origin = host['origin']
    require(plan['rule'] == RULE and plan['access_proof'] == ACCESS and not origin.get('generated')
            and plan['generated_name'] == host['name'] + F.MARKER + format(plan['constant'], '04x')
            and member['owner'] == host['name'] and member['class_id'] == host['class_id']
            and member['class_sha256'] == origin['sha256'] and member['loader'] == origin['loader']
            and member['source_id'] == origin['source_id'] and member['access'] == 0x404
            and member['code_sha256'] is None, 'protected_original_host_contract_changed')
    require(plan['interface']['name'] == SUPPLIER and plan['captures'] == [receiver]
            and plan['factory_descriptor'] == '(' + receiver + ')L' + SUPPLIER + ';'
            and (plan['sam_name'], plan['sam_descriptor'], plan['sam_result']) == ('get', GET, GET[2:])
            and plan['sam_arguments'] == plan['instantiated_arguments'] == []
            and plan['implementation_arguments'] == [receiver], 'single_bound_Supplier_required')
    result = plan['implementation_result']
    require(result.startswith('L') and result.endswith(';') and plan['instantiated_result'] == result
            and plan['instantiated_descriptor'] == member['descriptor'] == '()' + result
            and not member['name'].startswith('<') and impl == dict(reference_kind=5, interface=False,
                owner=host['name'], name=member['name'], descriptor=member['descriptor']),
            'exact_bound_reference_result_required')
    require(plan['invocation'] == dict(reference_kind=5, opcode=0xb6, receiver_source='capture0',
                declared_arguments=[], effective_arguments=[receiver],
                declaring_owner_initialization_requested=False, direct_declared_Java_body_required=False),
            'virtual_dispatch_on_captured_host_required')


def site(sources, cls, constant):
    plan = _site(sources, cls, constant)
    validate(plan)
    return plan


def generated_class(plan):
    validate(plan)
    return F.generated_class(plan)
