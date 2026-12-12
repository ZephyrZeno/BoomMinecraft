"""Lower static boolean Lambdas with int captures and reference SAM parameters.

The original Class reader checks the bootstrap handle, caller instructions,
assignability, loader and declaring class. Reuse the ABI2 scalar layout and
guarded assembly writer without widening either of their existing rules.
"""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load():
    path = Path(__file__).with_name('normal-lambda-reference-predicate-assembly.py')
    spec = importlib.util.spec_from_file_location('int_capture_predicate_base', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ASM = _load()
REF, RUNTIME = ASM.F, ASM.R
C, E, S, H = REF.C, REF.E, REF.S, REF.H
require, reference, clone = REF.require, REF.reference, REF.clone
RULE = 'normal-lambda-int-capture-reference-predicate-v1'


def _parameters(captures, sam, instantiated, target):
    return ('I' in captures and all(t == 'I' or reference(t) for t in captures)
            and 0 < len(sam) == len(instantiated) <= 15 and len(captures) <= 15
            and len(target) == len(captures) + len(sam) <= 16
            and target[:len(captures)] == captures
            and all(reference(t) for t in sam + instantiated + target[len(captures):]))


def _boundary(captures, sam, instantiated, target):
    require(_parameters(captures, sam, instantiated, target),
            'Exact int/reference captures and reference SAM arguments required')


def domain(plan):
    return (plan.get('rule') == RULE and plan['implementation']['reference_kind'] == 6
            and plan['sam_result'] == plan['instantiated_result'] == plan['implementation_result'] == 'Z'
            and _parameters(plan['captures'], plan['sam_arguments'], plan['instantiated_arguments'],
                            plan['implementation_arguments']))


_site = clone(REF._site, RULE=RULE, parameter_boundary=_boundary)
instructions = clone(REF.instructions, RULE=RULE)
instruction_origin = clone(REF.instruction_origin, instructions=instructions)


def site(sources, host, constant):
    plan = _site(sources, host, constant)
    require(domain(plan), 'Static boolean predicate with int capture required')
    require(instructions(plan) == REF.X.occurrences(sources, host, constant),
            'Every original caller and bytecode offset required')
    return plan


def verify_contract(sources, plan):
    require(site(sources, sources.classes[plan['host']['class_id']], plan['constant']) == plan,
            'Original int capture predicate contract differs')
    return True


selected_callers = clone(REF.selected_callers, verify_contract=verify_contract, instructions=instructions)
verify_instruction_origin = clone(REF.verify_instruction_origin, verify_contract=verify_contract,
                                  instruction_origin=instruction_origin, instructions=instructions)
generated_class = clone(REF.generated_class, domain=domain, instructions=instructions)
capture_layout = clone(REF.capture_layout, domain=domain)
_record_layout = clone(REF._record_layout, capture_layout=capture_layout)
_record = clone(REF.record, capture_layout=capture_layout, _record_layout=_record_layout,
                verify_contract=verify_contract, generated_class=generated_class, instruction_origin=instruction_origin)
record = clone(RUNTIME.MIRROR.record, S=SimpleNamespace(record=_record))
_contract = SimpleNamespace(RULE=RULE, domain=domain, clone=clone, E=E, C=C, S=S, H=H, capture_layout=capture_layout,
                            verify_contract=verify_contract, selected_callers=selected_callers,
                            verify_instruction_origin=verify_instruction_origin, instructions=instructions,
                            instruction_origin=instruction_origin, generated_class=generated_class)
semantics = clone(RUNTIME.semantics, F=_contract)
_record_semantics = clone(RUNTIME.record_semantics, F=_contract, semantics=semantics)
_validate_fields = clone(RUNTIME.validate_fields, F=_contract)
_validate = clone(RUNTIME._normal_record, F=_contract, record_semantics=_record_semantics,
                  validate_fields=_validate_fields)


def normal_record(record, blob, cid, uid, fid, *, mirror_authority):
    return clone(_validate, mirror_authority=mirror_authority)(record, blob, cid, uid, fid)


binding = clone(ASM.binding, F=_contract)
_lower = clone(ASM._body, F=_contract)
_render = clone(ASM._render, F=_contract, R=SimpleNamespace(semantics=semantics), binding=binding, _body=_lower)
_body = clone(ASM.body, _render=_render)


def body(record, sources, *, selection, available_symbols):
    text, proof = _body(record, sources, selection=selection, available_symbols=available_symbols)
    ints = [field for field in record['layout']['fields'] if field['descriptor'] == 'I']
    require(ints and all(not f['reference'] and f['storage_bytes'] == 4 and f['offset'] % 4 == 0 for f in ints),
            'Captured ints must be aligned scalar fields outside the reference prefix')
    return text, dict(proof, int_capture_offsets=[f['offset'] for f in ints])


def render(records, sources, failure_symbol, selection, available_symbols):
    def emit(item, inputs):
        return body(item, inputs, selection=selection, available_symbols=available_symbols)
    renderer, inverse = H.project(RUNTIME.BASE.S.render, [
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(F.verify_contract(sources,record['contract']), 'Exact int capture predicate contract required')")],
        dict(F=_contract, ASM=SimpleNamespace(body=emit)))
    return dict(renderer(records, sources, failure_symbol), renderer_Source_inverse=inverse,
                real_runtime_graph_admitted=False)
