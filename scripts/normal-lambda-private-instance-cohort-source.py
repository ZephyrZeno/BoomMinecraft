"""Original same-lookup-class private REF5 contracts with complete CP provenance.

This additive profile leaves public REF5/9, historical REF7 and private interface
rules unchanged. Original Class/Code, access, annotation, loader and module
checks precede generation. A private declaration is non-overridable; its normal
Java entry is qualified separately from the generated closure's Class bytes.
"""
import copy
import importlib.util
from pathlib import Path
import re
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


PUBLIC = load('private_instance_preserved_public', 'normal-lambda-instance-source.py')
INTERFACE = load('private_instance_preserved_interface', 'normal-lambda-private-interface-source.py')
SHARED = load('private_instance_original_occurrences', 'normal-lambda-shared-cp-source.py')
CALLERS = load('private_instance_original_callers', 'normal-lambda-instance-cohort-source.py')
H = INTERFACE.H
C = PUBLIC.C
require = C.require
RULE = 'normal-lambda-own-private-virtual-reference-cohort-v1'
POLICY = dict(original_handle_kind=5, invocation_opcode=182,
    same_original_lookup_class_only=True, private_concrete_nonstatic_only=True,
    hidden_nestmate=True, reference_captures_and_arguments=True,
    exact_primitive_or_reference_results=True, discard_result_for_void=True,
    boxing=False, virtual_override_selection_required=False,
    original_Java_Code_modified=False, native_or_game_admission=False)


def clone(function, **bindings):
    result = types.FunctionType(function.__code__, dict(function.__globals__, **bindings),
                                function.__name__, function.__defaults__)
    result.__kwdefaults__ = copy.copy(function.__kwdefaults__)
    return result


def private_target(sources, host, target, member):
    require(host['id'] == target['id'] and host['name'] == target['name']
            and host['origin'] == target['origin'], 'Private REF5 requires the original lookup class declaration')
    require(not (host['access'] | target['access']) & 0x200
            and not host['origin'].get('generated'), 'Original lookup class required')
    require(member['class_id'] == host['id'] and member['owner'] == host['name']
            and member['class_sha256'] == host['origin']['sha256'], 'Exact original private class member required')
    require(member['access'] & 7 == 2 and not member['access'] & (8 | 0x100 | 0x400)
            and re.fullmatch('[0-9a-f]{64}', member.get('code_sha256') or '')
            and not member['name'].startswith('<'), 'Private concrete nonstatic Java method required')
    return PUBLIC.ordinary_instance_target(sources, target, member)


_site, SOURCE_INVERSE = H.project(PUBLIC.instance_site, [
    ("require(implementation['reference_kind'] in (5,9),'public_virtual_or_interface_implementation_required')",
     "require(implementation['reference_kind']==5 and implementation['interface']is False,'Original private class REF5 required')"),
    ("require(not target_member['access']&8 and target_member['access']&1 and target_cls['access']&1,\n        'public_original_declared_instance_target_required')",
     "require(private_target(sources,cls,target_cls,target_member),'Original private class access required')"),
    ('ordinary_target=ordinary_instance_target(sources,target_cls,target_member)',
     'ordinary_target=private_target(sources,cls,target_cls,target_member)'),
    ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
     "require(occurrences,'Every original private factory occurrence required')"),
    ('source_instruction=occurrences[0],binding_label=',
     'source_instruction=occurrences[0],source_instructions=occurrences,binding_label='),
], dict(RULE=RULE, private_target=private_target))


def site(sources, host, constant):
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp) and raw.cp[constant] is not None
            and raw.cp[constant][0] == 18, 'Original InvokeDynamic constant required')
    bootstrap, _ = raw.cp[constant][1]
    handle, args = raw.bootstraps[bootstrap]
    require(raw.cp[handle] is not None and raw.cp[handle][0] == 15, 'Original bootstrap handle required')
    bsm = C.handle(raw, handle)
    require((bsm['reference_kind'], bsm['owner'], bsm['name'], bsm['descriptor'], bsm['interface'])
            == (6, C.BOOTSTRAP, 'metafactory', C.DESCRIPTOR, False), 'Exact standard metafactory required')
    require(len(args) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] is not None for i in args)
            and tuple(raw.cp[i][0] for i in args) == (16, 15, 16), 'Original MethodType/Handle/MethodType required')
    plan = _site(sources, host, constant)
    target = sources.classes[plan['implementation_member']['class_id']]
    plan['private_access'] = dict(lookup_host=copy.deepcopy(host), declaring_Class=copy.deepcopy(target['origin']),
        target_method=plan['implementation_member']['method'], hidden_nestmate=True, STRONG=True,
        raw_NestHost_invented=False, private_method_non_overridable=True,
        original_handle_preserved=True, handle_normalization_required=False)
    plan['access_proof'] = 'same_original_lookup_class_hidden_nestmate_private_non_overridable'
    plan['invocation'].update(exact_original_normal_member_entry_required=True,
                              virtual_override_selection_required=False)
    require(plan['source_instructions'] == SHARED.occurrences(sources, host, constant),
            'Complete original private factory Code-PC provenance required')
    return plan


def instructions(plan):
    rows = plan['source_instructions']
    require(plan['rule'] == RULE and isinstance(rows, list) and rows and rows[0] == plan['source_instruction'],
            'Exact original private occurrence list required')
    require(len({(r['method'], r['pc']) for r in rows}) == len(rows), 'Duplicate original private occurrence')
    require(all(set(r) == {'method','name','descriptor','pc','code_sha256'} and type(r['method']) is int
                and type(r['pc']) is int and r['pc'] >= 0 and re.fullmatch('[0-9a-f]{64}', r['code_sha256'])
                for r in rows), 'Complete private caller identity required')
    return copy.deepcopy(rows)


def verify_contract(sources, plan):
    rows = instructions(plan)
    require(site(sources, sources.classes[plan['host']['class_id']], plan['constant']) == plan,
            'Original private Class/Code/CP/access contract differs')
    return rows


def instruction_origin(plan):
    rows = instructions(plan)
    result = dict(host_method=rows[0]['method'], host_Code_sha256=rows[0]['code_sha256'],
                  site=plan['constant'], pc=rows[0]['pc'])
    if len(rows) > 1:
        result['host_instructions'] = rows
    return result


def generated_class(plan):
    instructions(plan)
    require(plan['implementation']['reference_kind'] == 5 and not plan['implementation']['interface']
            and plan['private_access']['private_method_non_overridable'], 'Qualified private REF5 Class program required')
    return PUBLIC.generated_class(plan)


record = clone(SHARED.record, verify_contract=verify_contract, generated_class=generated_class,
               instruction_origin=instruction_origin)
selected_callers = clone(CALLERS.selected_callers, verify_contract=verify_contract)
