"""Resolve unbound public interface method references returning a Guava Function.

A Function redeclares Object.equals and inherits the JDK apply method. Check
all three declarations plus Object.equals before accepting this SAM. The
generated apply method must retain the receiver cast and invokeinterface.
The class bytes are compiler input. They do not install a runtime factory.
"""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


H = _load('normal-lambda-initializer-source')
FUNCTION = _load('normal-lambda-function-declarations')
SHARED = _load('normal-lambda-shared-cp-source')
BASE = H.PUBLIC
require = BASE.require
RULE = 'normal-lambda-guava-function-interface-v1'

# Preserve the public instance parser's bootstrap, access, annotation, type,
# loader and module checks. Record every original use of this constant.
_instance, SOURCE_INVERSE = H.project(BASE.instance_site, [
    ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
     "require(occurrences,'Missing original Function call')"),
    ("source_instruction=occurrences[0],binding_label=",
     "source_instruction=occurrences[0],source_instructions=occurrences,binding_label="),
    ("require(abstract=={(name,sam)},'single_exact_erased_SAM_required')",
     "members=declarations(C,sources,interface,abstract,name,sam)"),
    ("return dict(schema=1,rule=RULE,host=",
     "return dict(schema=1,rule=RULE,function_declarations=members,host=")
], dict(declarations=FUNCTION.declarations, RULE=RULE))


def _check(plan):
    require(plan['rule'] == RULE and FUNCTION.matches(plan)
            and plan['factory_descriptor'] == '()L' + FUNCTION.FUNCTION + ';'
            and not plan['captures'], 'Expected an unbound Guava Function')
    handle = plan['implementation']
    member = plan['implementation_member']
    invocation = plan['invocation']
    require(handle['reference_kind'] == 9 and handle['interface'] is True
            and invocation['reference_kind'] == 9 and invocation['opcode'] == 185
            and invocation['receiver_source'] == 'SAM0' and invocation['declared_arguments'] == []
            and invocation['direct_declared_Java_body_required'] is False
            and invocation['declaring_owner_initialization_requested'] is False
            and member['access'] & 0xB == 1
            and all(handle[k] == member[k] for k in ('owner', 'name', 'descriptor')),
            'Expected a public instance interface method')
    receiver = 'L' + handle['owner'] + ';'
    concrete = plan['instantiated_arguments']
    result = plan['implementation_result']
    require(len(concrete) == 1 and BASE.reference(concrete[0]) and BASE.reference(result)
            and plan['implementation_arguments'] == invocation['effective_arguments'] == [receiver]
            and handle['descriptor'] == '()' + result
            and plan['instantiated_descriptor'] == '(' + concrete[0] + ')' + plan['instantiated_result']
            and plan['sam_arguments'] == ['Ljava/lang/Object;'] and plan['sam_result'] == 'Ljava/lang/Object;'
            and BASE.reference(plan['instantiated_result']), 'Expected a single reference receiver and result')


def site(sources, host, constant):
    plan = _instance(sources, host, constant)
    _check(plan)
    calls = SHARED.occurrences(sources, host, constant)
    require(plan['source_instructions'] == calls and plan['source_instruction'] == calls[0],
            'Function occurrences differ from the original class')
    return plan


def generated_class(plan):
    _check(plan)
    return BASE.generated_class(plan)


def verify_class(sources, host, constant, plan, blob):
    """Re-resolve the original site and check the exact generated interface invocation."""
    require(plan == site(sources, host, constant), 'Original Function method reference changed')
    require(blob == generated_class(plan), 'Generated Function class changed')
    raw = BASE.I.Source(blob)
    require(raw.interfaces == [FUNCTION.FUNCTION]
            and [m['name'] for m in raw.methods] == ['<init>', '$capture', 'apply']
            and raw.methods[-1]['descriptor'] == FUNCTION.APPLY[1], 'Generated Function methods changed')
    code = raw.code(raw.methods[-1])['bytes']
    ops = list(BASE.I.stream(code))
    expected = [25]
    if plan['instantiated_arguments'] != plan['sam_arguments']:
        expected.append(192)
    expected.append(185)
    if plan['implementation_result'] != plan['instantiated_result']:
        expected.append(192)
    expected.append(176)
    require([op['opcode'] for op in ops] == expected and code[1] == 1,
            'Expected receiver load, reference conversions, invokeinterface and reference return')
    pc = next(op['pc'] for op in ops if op['opcode'] == 185)
    member = raw.member(int.from_bytes(code[pc+1:pc+3], 'big'))
    require(code[pc+3:pc+5] == bytes([1, 0])
            and all(member[k] == plan['implementation'][k] for k in ('owner', 'name', 'descriptor', 'interface')),
            'Generated interface invocation differs from the method reference')
    return dict(verified=True, invoke_PC=pc, opcodes=expected, target=member,
                abstract_declaration_called_directly=False, linked=False, executed=False)
