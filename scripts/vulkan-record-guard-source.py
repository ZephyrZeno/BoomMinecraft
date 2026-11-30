"""Source-only VRG1 extension of the repaired ABI2 Vulkan frame lower.

Three declared Sidecar seams plus an appended fragment have a complete source
inverse. No compiler, linker, Vulkan or native entry is invoked by this tool.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT/'native/providers/vulkan_record_guard.asm.inc'
KERNEL_SHA256 = 'c3404a3e41e0033e0bda85dab20163e376a3bdbc021b6d77720e1bf2c06841ce'
FRAME_SHA256 = '95b27f4873774829cae9506177dcbc1a0342b326579f4ba50faabd8c427e0c17'
EXPORTS = {'boom_vulkan_frame_record_acquire', 'boom_vulkan_frame_record_release'}
ABI = dict(version=1, stamp=0x31475256, sidecar_version=2, sidecar_bytes=2048,
           base_version=2, base_bytes=4096, expected_frame_bytes=128, guard_bytes=192,
           canonical_frame_offset=64, token_prefix=0xA700000000000001,
           next_sequence=176, live_token=184, frame_token=192, child_token=200,
           session=208, base_generation=216, thread=224, stamp_offset=232, stamp_version_offset=236,
           maximum_sequence=0xFFFFFFFE, release_argument='const Guard192 pointer',
           token_lifetime='one initialized Sidecar through attach/detach; not globally unique after external zero/recreation',
           draw_or_queue_operations=False, managed_oops=False)
SEAMS = [
    ('versioned_header_stamp',
     ' cmp QWORD PTR [rcx+56],0\n je vf_header_done\n mov eax,1\n',
     ' cmp QWORD PTR [rcx+56],0\n je vf_header_done\n'
     ' cmp DWORD PTR [rcx+232],031475256h\n jne vf_header_done\n'
     ' cmp DWORD PTR [rcx+236],1\n jne vf_header_done\n mov eax,1\n'),
    ('all_mutator_live_guard_rejection',
     ' cmp DWORD PTR [rbx+168],0\n jne vf_enter_busy\n xor eax,eax\n',
     ' cmp DWORD PTR [rbx+168],0\n jne vf_enter_busy\n'
     ' cmp QWORD PTR [rbx+184],0\n jne vf_enter_busy\n xor eax,eax\n'),
    ('initialize_monotonic_guard_domain',
     ' mov QWORD PTR [rbx+88],1\n mov DWORD PTR [rbx+100],16\n',
     ' mov QWORD PTR [rbx+88],1\n mov QWORD PTR [rbx+176],1\n'
     ' mov DWORD PTR [rbx+232],031475256h\n mov DWORD PTR [rbx+236],1\n'
     ' mov DWORD PTR [rbx+100],16\n'),
]
FRAME_ORIGINS = [
    dict(offset=0, bytes=16, source='Frame header magic32464B56/ABI2/bytes128/recording1'),
    dict(offset=16, bytes=8, source='exact Sidecar self'),
    dict(offset=24, bytes=8, source='Sidecar.Q128 current frame token'),
    dict(offset=32, bytes=8, source='Sidecar.Q120 current live child, checked by vf_child'),
    dict(offset=40, bytes=8, source='Base.Q136 command buffer'),
    dict(offset=48, bytes=8, source='Base.Q1080[Sidecar.D108], index<Base.D248 and16'),
    dict(offset=56, bytes=4, source='Sidecar.D108 image index'),
    dict(offset=60, bytes=4, source='Base.D240 format'),
    dict(offset=64, bytes=8, source='Base.Q232 extent width/height'),
    dict(offset=72, bytes=8, source='COLOR_ATTACHMENT2 initial and final'),
    dict(offset=80, bytes=8, source='Sidecar.Q72 session'),
    dict(offset=88, bytes=8, source='Base.Q96 device'),
    dict(offset=96, bytes=32, source='vf_begin zeroed full Frame128; reserved QWORDs zero'),
]


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(text):
    return hashlib.sha256(text.encode('utf8')).hexdigest()


def _once(text, before, after):
    require(text.count(before) == 1, 'Unique record-guard seam required')
    return text.replace(before, after, 1)


def _frame(text, name):
    start = re.search(r'^VF_FRAME '+re.escape(name)+r',\d+(?:,PUBLIC)?$', text, re.M)
    require(start is not None, 'Expected frame function '+name)
    stop = re.search(r'^ VF_RETURN '+re.escape(name)+r',\d+$', text[start.end():], re.M)
    require(stop is not None, 'Expected complete frame return '+name)
    return text[start.start():start.end()+stop.end()]


def _source_contract(frame, guard):
    require(type(frame) is str and sha(frame) == FRAME_SHA256, 'Exact frozen frame source authority required')
    require(type(guard) is str and guard.endswith('\n') and '\r' not in guard and '\0' not in guard and
            sha(guard) == KERNEL_SHA256, 'Exact versioned guard fragment authority required')
    require(not re.search(r'^\s*(?:END|\.data)\s*$', guard, re.M | re.I), 'Guard fragment must not close wrapper or own global mutable storage')
    require(set(re.findall(r'^PUBLIC (\w+)$', guard, re.M)) == EXPORTS, 'Exact acquire/release exports required')
    require(set(re.findall(r'^\s*call (\w+)\s*$', guard, re.M)) <=
            {'vf_enter','vf_header','GetCurrentThreadId','vf_output','vf_disjoint','vf_child',
             'vrg_canonical_frame','vrg_equal_frame','vf_zero','vf_copy','vrg_release_enter'},
            'Guard cannot dispatch GPU, callback or arbitrary indirect operations')
    require(not re.search(r'\[(?:rbx|rcx)\+(?:17[6-9]|18\d|19\d|2[0-3]\d)\]', frame), 'Sidecar reserved guard domain already used')
    original = _frame(frame, 'vf_enter')
    release = _frame(guard, 'vrg_release_enter')
    expected = original.replace('vf_enter_', 'vrg_re_').replace('VF_FRAME vf_enter,', 'VF_FRAME vrg_release_enter,').replace('VF_RETURN vf_enter,', 'VF_RETURN vrg_release_enter,')
    require(release == expected, 'Release bypasses more than the live-guard admission check')
    mutators = ('attach','child_acquire','child_release','begin','end','abort','close','pump')
    for name in mutators:
        require(_frame(frame, 'boom_vulkan_frame_owner_'+name).count(' call vf_enter\n') == 1,
                'Missing inherited mutator admission '+name)
    require('cmp DWORD PTR [r10+20],1' in frame and 'cmp [r10+2440],r11' in frame,
            'Exact attached Base active/session reservation required')
    begin = _frame(frame, 'boom_vulkan_frame_owner_begin')
    required = [
        ' lea rcx,[rbx+256]\n mov edx,128\n call vf_zero',
        ' mov DWORD PTR [rbx+256],032464B56h\n mov DWORD PTR [rbx+260],2\n mov DWORD PTR [rbx+264],128\n mov DWORD PTR [rbx+268],1',
        ' mov [rbx+272],rbx', 'mov rax,[rbx+128]\n mov [rbx+280],rax', 'mov [rbx+288],r13',
        'mov rax,[r12+136]\n mov [rbx+296],rax', 'mov rax,[r12+rsi*8+1080]\n mov [rbx+304],rax',
        'mov [rbx+312],esi', 'mov eax,[r12+240]\n mov [rbx+316],eax', 'mov rax,[r12+232]\n mov [rbx+320],rax',
        'mov DWORD PTR [rbx+328],2\n mov DWORD PTR [rbx+332],2',
        'mov rax,[rbx+72]\n mov [rbx+336],rax', 'mov rax,[r12+96]\n mov [rbx+344],rax',
    ]
    require(all(item in begin for item in required), 'Canonical Frame128 construction changed')
    return dict(reserved_slots_unreferenced_by_old_sidecar=True,
                canonical_Frame128_fields=FRAME_ORIGINS, release_entry_matches_original_protocol=True,
                all_inherited_mutators_use_vf_enter=list(mutators),
                inherited_init_requires_all_zero=True, attached_Base_active_reservation_preserved=True)


def assembly(original_base, original_frame, guard, *, frame_renderer, error_renderer, legacy_signatures=False):
    """Pure source composition. Explicit modules are trusted frozen producers."""
    contract = _source_contract(original_frame, guard)
    require(type(legacy_signatures) is bool, 'Explicit legacy-signature choice required')
    old, inherited = error_renderer.assembly(original_base, original_frame,
        inherited_renderer=frame_renderer, legacy_signatures=legacy_signatures)
    require(inherited.get('complete_old_combined_source_inverse') is True and old.endswith('\nEND\n'),
            'Exact repaired648 combined source required')
    text = old
    for _, before, after in SEAMS:
        text = _once(text, before, after)
    suffix = '\n'+guard+'\n'
    text = text[:-4]+suffix+'END\n'
    restored = text[:-len(suffix+'END\n')]+'END\n'
    for _, before, after in reversed(SEAMS):
        restored = _once(restored, after, before)
    require(restored == old, 'Complete original repaired lower inverse differs')
    old_funcs = re.findall(r'^VF_FRAME (\w+),', original_frame, re.M)
    changed = {'vf_enter','boom_vulkan_frame_owner_init'}
    for name in old_funcs:
        if name not in changed:
            require(_frame(text, name) == _frame(old, name), 'Unexpected old frame function change '+name)
    require(text.split('; V2 extension follows', 1)[0] == old.split('; V2 extension follows', 1)[0],
            'Repaired Vulkan base prefix changed')
    return text, dict(schema='ASM_vulkan_record_guard_source_v1', record_guard_abi=ABI,
        old_repaired_combined_SHA256=sha(old), projected_combined_SHA256=sha(text),
        original_frame_SHA256=sha(original_frame), guard_fragment_SHA256=sha(guard),
        exact_old_source_changes=[dict(name=n,before=b,after=a) for n,b,a in SEAMS],
        changed_old_functions=['vf_header','vf_enter','boom_vulkan_frame_owner_init'],
        guard_fragment_append_bytes=len(suffix.encode()), complete_old_repaired_source_inverse=True,
        inherited_error_output_proof=inherited, contract=contract,
        new_exports=sorted(EXPORTS), old_public_signatures_unchanged=True,
        old_unextended_Sidecar_rejected=True, base_abi2_and_sidecar_abi2_with_VRG1_stamp=True,
        guard_has_Vulkan_or_draw_or_queue_calls=False, new_persistent_roots=[],
        one_replacement_combined_unit_required=True, old_combined_object_must_not_also_be_linked=True,
        physical_proof_required='Map retained functions/direct internal branches and compare all non-delta code, relocations, data and unwind; new frames need unwind validation.',
        machine_verified=False, native_verified=False, original_Java_adapter=False, full_game_ready=False)


def artifact(path):
    p = Path(path).resolve()
    return dict(path=str(p), digest=dict(size=p.stat().st_size, sha256=hashlib.sha256(p.read_bytes()).hexdigest()))


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--base-kernel', type=Path, default=ROOT/'native/providers/vulkan_render_owner.asm.inc')
    parser.add_argument('--frame-kernel', type=Path, default=ROOT/'native/providers/vulkan_frame_owner_v2.asm.inc')
    parser.add_argument('--guard-kernel', type=Path, default=KERNEL)
    parser.add_argument('--frame-source-api', type=Path, default=ROOT/'scripts/vulkan-frame-owner-source.py')
    parser.add_argument('--error-source-api', type=Path, default=ROOT/'scripts/vulkan-error-output-owner-source.py')
    parser.add_argument('--legacy-signatures', action='store_true')
    a = parser.parse_args(argv)
    output = a.output.resolve()
    require(any(output.is_relative_to(ROOT/n) for n in ('.boom','target','dist')) and not output.exists(), 'Fresh ignored project output required')
    paths = [Path(__file__),a.base_kernel,a.frame_kernel,a.guard_kernel,a.frame_source_api,a.error_source_api]
    before = [artifact(p) for p in paths]
    text, model = assembly(a.base_kernel.read_text(), a.frame_kernel.read_text(), a.guard_kernel.read_text(),
        frame_renderer=module('record_guard_frozen_frame_source', a.frame_source_api),
        error_renderer=module('record_guard_frozen_error_source', a.error_source_api), legacy_signatures=a.legacy_signatures)
    require(before == [artifact(p) for p in paths], 'Source inputs changed during projection')
    output.mkdir(parents=True)
    def save(name, value):
        p = output/name
        with p.open('x', encoding='utf-8', newline='\n') as f:
            f.write(value if isinstance(value,str) else json.dumps(value,indent=2)+'\n')
        return artifact(p)
    asm = save('actual.asm', text)
    canonical = save('canonical.asm', text)
    proof = save('source-model.json', model)
    require(before == [artifact(p) for p in paths], 'Source inputs changed during output')
    receipt = save('verification.json', dict(verified=True, source_only=True, assembly=asm, canonical_assembly=canonical,
        source_model=proof, inputs=before, inputs_before_after_equal=True, machine_verified=False, native_verified=False,
        ML_LINK_Native_GPU_Guest_Git=False))
    print(json.dumps(receipt))


if __name__ == '__main__':
    main()
