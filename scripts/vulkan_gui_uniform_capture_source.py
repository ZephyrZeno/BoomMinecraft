"""Replay the client Source inputs for the composed ASM GUI capture kernel."""
import argparse
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import vulkan_java_matrix_source as M
import vulkan_java_matrix_build as MB
import vulkan_java_color_source as C
import vulkan_java_uniform_presence_source as P
import vulkan_java_render_thread_source as T

U = M.module('gui_capture_uniform_Source', ROOT / 'scripts/vulkan-ui-uniform-source.py')
need, artifact, checked, save = M.need, M.artifact, M.checked, M.save
TEMPLATE = ROOT / 'native/providers/vulkan_gui_uniform_capture_v1.asm'
EXPORTS = ('boom_vulkan_gui_uniform_capture_v1',
           'boom_vulkan_gui_uniform_color_static_cell_address_v1')
READERS = dict(matrix=M, color=C, presence=P, thread=T)
DEFAULTS = dict(
    matrix='.boom/vulkan-java-matrix-v713-a/source-a/verification.json',
    color='.boom/vulkan-java-color-v716-a/source-a/verification.json',
    presence='.boom/vulkan-java-uniform-presence-v717-a/source-b/verification.json',
    thread='.boom/vulkan-java-render-thread-v721-a/source-a/verification.json',
    writer='.boom/vulkan-ui-uniform-publication-v667-a/formal-source-a/verification.json')


def read(ref):
    return json.loads(checked(ref).read_bytes())


def unique(refs):
    result = {}
    for ref in refs:
        key = ref['path'].casefold()
        need(key not in result or result[key]['digest'] == ref['digest'], 'One input identity')
        result[key] = ref
    return list(result.values())


def audit(text):
    need(set(re.findall(r'^PUBLIC (\w+)$', text, re.M)) == set(EXPORTS), 'Closed capture exports')
    expected = [T.EXPORTS[0], P.EXPORTS[0], M.EXPORTS[0], M.EXPORTS[0],
                T.EXPORTS[0], C.EXPORTS[0], 'boom_ui_uniform_snapshot_write_v1']
    need(re.findall(r'^ call (\w+)$', text, re.M) == expected, 'Exact real-reader/writer call order')
    guard = '\n VGC_CONTEXT\n'
    for name in set(expected[:-1]):
        need(text.count(' call ' + name + guard) == expected.count(name), 'Full first-error guard ' + name)
    need(re.findall(r'^(\w+) PROC FRAME$', text, re.M) == [EXPORTS[0]], 'One real FRAME')
    need(not re.search(r'(?i)OpenGL|WGL|LoadLibrary|GetProcAddress', text), 'No legacy/dynamic fallback')
    need('cmp QWORD PTR [rbx+16],0' in text and
         text.index(' VGC_CONTEXT\n') < text.index(' cmp r9,176'), 'Pending precedes span work')
    return dict(verified=True, call_order=expected, FRAME_count=1, private_packet_bytes=160,
                sole_output_publisher='boom_ui_uniform_snapshot_write_v1')


def components(refs):
    proofs, contracts, inputs = {}, {}, []
    for name, module in READERS.items():
        ref = refs[name]
        if name == 'matrix':
            proof = MB.validate_source(ref)
            facts, _, resolved = M.source_inputs(checked(proof['facts']), checked(proof['retained_inputs']))
            contract, _ = M.project(facts, resolved)
            need(json.loads(json.dumps(contract)) == read(proof['contract']), 'Full original matrix replay')
        else:
            proof, contract = module.validate(ref)
        proofs[name], contracts[name] = proof, contract
        inputs += [ref, artifact(module.__file__), proof['contract'], proof['assembly'], *proof['inputs']]
    proof, contract = U.load_prepared(checked(refs['writer']))
    proofs['writer'], contracts['writer'] = proof, contract
    inputs += [refs['writer'], artifact(U.__file__), artifact(MB.__file__),
               proof['contract'], proof['assembly'], *proof['inputs']]
    p = contract['programs'][0]
    need((p['id'], p['name'], p['input_bytes'], p['snapshot_bytes'], p['present_mask']) ==
         (1, 'rendertype_gui', 160, 176, 7), 'Exact GUI packet, no inferred program registry')
    for name in READERS:
        need(contracts[name]['namespace']['input_fingerprint'] == M.NAMESPACE,
             'One client Source namespace across all readers')
    return proofs, contracts, unique(inputs)


def derive_contract(contracts):
    return dict(schema='vulkan_gui_uniform_capture_contract_v1',
        namespace=M.NAMESPACE, program=contracts['writer']['programs'][0],
        layout_tag=contracts['writer']['layout_tag'],
        request=dict(bytes=48, alignment=8, magic=0x31434756, ABI=1, program=1,
                     gfn=16, ModelViewMat=24, ProjMat=32, reserved_zero=40),
        original_static=dict(owner=27944, declared_slot=19, name='shaderColor', descriptor='[F',
                             symbol='boom_s27944_19', binding=EXPORTS[1]),
        status=dict(OK=0, CONTEXT=1, SPAN_OR_REQUEST=2, THREAD_MISMATCH=3,
                    REQUIRED_FIELD_MISSING=4, WRITER_ERROR_BASE=256),
        caller_contract='Live typed native spans and Source metadata; same nonmoving ASM heap; '
            'all Java inputs and both bound static cells rooted and stable; no concurrent GC, mutation, '
            'binding change or teardown. Production shader/program/resource/root admission remains external.',
        original_UID_replaced=False, original_Java_getter_or_exception_executed=False,
        shader_registry_or_production_roots_admitted=False, GPU_executed=False, full_game_ready=False)


def prepare(args):
    out = args.output.resolve()
    need(out.is_relative_to(ROOT / '.boom') and not out.exists(), 'Fresh ignored Source output')
    refs = {name: artifact(getattr(args, name + '_source')) for name in DEFAULTS}
    _, contracts, inputs = components(refs)
    text = TEMPLATE.read_text(encoding='utf8')
    checks = audit(text)
    inputs = unique([*inputs, artifact(__file__), artifact(TEMPLATE)])
    for ref in inputs:
        checked(ref)
    out.mkdir(parents=True)
    contract = derive_contract(contracts)
    return save(out / 'verification.json', dict(schema='vulkan_gui_uniform_capture_Source_v1',
        verified=True, Source_only=True, components=refs, contract=save(out / 'contract.json', contract),
        assembly=save(out / 'actual.asm', text), canonical_assembly=save(out / 'canonical.asm', text),
        Source_checks=checks, inputs=inputs, inputs_before_after_equal=True,
        ML_LINK_Native_GPU_executed=False, full_game_ready=False))


def validate(ref):
    proof = read(ref)
    need(proof['schema'] == 'vulkan_gui_uniform_capture_Source_v1' and proof['verified'] and
         proof['Source_only'] and proof['inputs_before_after_equal'], 'Complete capture Source proof')
    for item in proof['inputs']:
        checked(item)
    _, contracts, _ = components(proof['components'])
    contract = read(proof['contract'])
    need(contract == derive_contract(contracts), 'Complete capture contract derived from original components')
    text = TEMPLATE.read_text(encoding='utf8')
    need(checked(proof['assembly']).read_bytes() == checked(proof['canonical_assembly']).read_bytes() ==
         text.encode() and audit(text) == proof['Source_checks'], 'Whole composed ASM Source replay')
    return proof, contract


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    for name, path in DEFAULTS.items():
        parser.add_argument('--' + name + '-source', type=Path, default=ROOT / path)
    print(json.dumps(prepare(parser.parse_args())), flush=True)
