"""Discover one original method's static-reference Lambda cohort for builds.

Every LambdaMetafactory instruction must satisfy the existing backend contract.
Other invokedynamic operations remain explicit separate work. This interface
does not allocate identities, select dependencies, emit Code or execute Java.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('method_lambda_original_contract', ROOT / 'scripts/normal-lambda-source.py')
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)
require = C.require


def discover(sources, prefix, namespace, class_id, method_id, trigger_constant):
    require(sources.base == prefix['base'] and
            json.loads(C.S.checked(namespace['base_prefix']).read_bytes()) == prefix,
            'Exact original Source domain and retained prefix required')
    require(type(class_id) is int and 0 <= class_id < len(sources.classes), 'Original Class identity required')
    host = sources.classes[class_id]
    require(not host['origin'].get('generated') and type(method_id) is int and method_id in host['method_ids'],
            'Original declared method identity required')
    raw = sources.raw(host)
    method = raw.methods[host['method_ids'].index(method_id)]
    code = raw.code(method)
    require(code is not None and type(trigger_constant) is int and 0 < trigger_constant < len(raw.cp),
            'Concrete original method and positive trigger CP required')
    code_sha = hashlib.sha256(code['bytes']).hexdigest()
    retained = prefix['generated'] + namespace.get('all_normal_additions', []) + namespace.get('all_slots', [])
    bindings = {}
    for record in retained:
        if 'contract' not in record:
            continue
        plan = record['contract']
        label = plan['binding_label']
        require(label not in bindings, 'Retained factory binding collision')
        bindings[label] = plan
    pending, existing, other = [], [], []
    targets = {}
    trigger = None
    for op in C.I.stream(code['bytes']):
        if op['opcode'] != 186:
            continue
        constant = op['operand']['Constant']
        symbol = raw.symbol(constant)['InvokeDynamic']
        if symbol['bootstrap']['owner'] != C.BOOTSTRAP:
            other.append(dict(pc=op['pc'],constant=constant,symbol=symbol))
            continue
        # No catch-and-skip: an unsupported Lambda keeps this cohort unqualified.
        plan = C.site(sources, host, constant)
        require(plan['rule'] == C.RULE and plan['source_instruction'] == dict(
            method=method_id,name=method['name'],descriptor=method['descriptor'],pc=op['pc'],code_sha256=code_sha),
            'Exact original method/PC/Code Lambda contract required')
        old = bindings.get(plan['binding_label'])
        if old is not None:
            require(old == plan, 'Retained factory contract differs from original Source')
            existing.append(plan)
        else:
            pending.append(plan)
            member = plan['implementation_member']
            require(member['method'] not in targets or targets[member['method']] == member,
                    'Original implementation identity collision')
            targets[member['method']] = member
        if constant == trigger_constant:
            trigger = plan
    require(trigger is not None, 'Trigger is not a supported Lambda instruction in this method')
    require(trigger['binding_label'] not in bindings, 'Trigger factory is already provided')
    pending.sort(key=lambda plan: plan['constant'])
    require(len({plan['constant'] for plan in pending}) == len(pending), 'Duplicate original constant requires a shared-site backend')
    return dict(schema='original_method_static_reference_Lambda_discovery_v1',
        host=dict(class_id=class_id,name=host['name'],origin=copy.deepcopy(host['origin'])),
        method=dict(id=method_id,name=method['name'],descriptor=method['descriptor'],Code_SHA256=code_sha),
        trigger_constant=trigger_constant,trigger_PC=trigger['source_instruction']['pc'],
        requests=[[class_id,plan['constant']] for plan in pending],contracts=copy.deepcopy(pending),
        retained_contracts=copy.deepcopy(existing),other_dynamic_sites=other,
        implementation_method_requests=[copy.deepcopy(targets[uid]) for uid in sorted(targets)],
        namespace_mutated=False,identities_allocated=False,dependencies_selected=False,Code_emitted=False,full_game_ready=False)
