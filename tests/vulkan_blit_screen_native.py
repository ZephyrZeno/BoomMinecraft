"""Original641 SPIR-V indexed blit on644 public frame/child capabilities.

Own-target asymmetric pixels establish RGB/orientation/alpha. A separate real
swapchain draw/present is not reported as presented-image readback or Java draw.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import sys
import threading
import time
import traceback
from uuid import uuid4

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import importlib.util


def module(name, path):
    s = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


S = module('original_blit_native_source', ROOT / 'scripts/vulkan-blit-screen-source.py')
V = module('original_blit_existing_tools', ROOT / 'scripts/vulkan-render-owner-source.py')
L = module('original_blit_public_lower', ROOT / 'scripts/vulkan-frame-owner-source.py')
W = module('original_blit_public_window_config', ROOT / 'tests/win32_window_owner_native.py')
P, U, Q = C.c_void_p, C.c_uint32, C.c_uint64


def check(value, message):
    if not value:
        raise AssertionError(message)


def fn(dll, name, result, *args):
    f = getattr(dll, name)
    f.restype, f.argtypes = result, args
    return f


class Guard:
    def __init__(self, size):
        self.size = size
        self.storage = (Q * ((size + 7) // 8 + 2))()
        self.storage[0], self.storage[-1] = 0x123456789ABCDEF0, 0xFEDCBA9876543210
        self.address = C.addressof(self.storage) + 8
        C.memset(self.address, 0xA5, size)

    def raw(self):
        return C.string_at(self.address, self.size)

    def check(self):
        check((self.storage[0], self.storage[-1]) == (0x123456789ABCDEF0, 0xFEDCBA9876543210), 'bounded output guards')


class Api:
    def __init__(self, image):
        self.dll = C.WinDLL(str(image))
        self.requests = 0
        signatures = dict(init=[P, P, P], open=[P, P], draw=[P, U], resume=[P], abort=[P], read=[P, P, Q], close=[P], status=[P, P, U])
        self.bl = {n: fn(self.dll, 'boom_vulkan_blit_screen_' + n, U, *a) for n, a in signatures.items()}
        self.lower = {n: fn(self.dll, L.CONTROL_PREFIX + n, U, *a) for n, a in dict(init=[P, P], attach=[P], status=[P, P, U], close=[P],
                        begin=[P, Q, P, U], end=[P, Q], abort=[P, Q]).items()}
        self.base = {n: fn(self.dll, L.BASE_PREFIX + n, U, *a) for n, a in dict(init=[P], open=[P, P], close=[P]).items()}
        self.pool = C.addressof((C.c_ubyte * 128).in_dll(self.dll, S.POOL))
        self.fault = fn(self.dll, 'fixture_blf_fault', None, U, U)
        system = C.WinDLL('kernel32.dll')
        fn(self.dll, 'fixture_blf_configure', None, P)(C.cast(system.GetProcAddress, P).value)

    def call(self, name, *args):
        self.requests += 1
        return self.bl[name](*args)

    def low(self, name, *args):
        self.requests += 1
        return self.lower[name](*args)

    def bc(self, name, *args):
        self.requests += 1
        return self.base[name](*args)

    def injected(self):
        return U.in_dll(self.dll, 'fixture_blf_fault_calls').value

    def output_failure(self, owner, poison=True):
        check(U.in_dll(self.dll, 'fixture_blf_failure_output_calls').value == 1 and
              U.in_dll(self.dll, 'fixture_blf_poison_calls').value == int(poison), 'one actual controlled output error, legal poison/NULL contract')
        pointer = Q.in_dll(self.dll, 'fixture_blf_last_output').value
        check(pointer and not owner <= pointer < owner + 4096, 'failing API output is temporary, never an owned resource cell')
        self.no_poison_cleanup()

    def no_poison_cleanup(self):
        check(U.in_dll(self.dll, 'fixture_blf_poison_destroy_calls').value == 0 and
              U.in_dll(self.dll, 'fixture_blf_poison_unmap_calls').value == 0,
              'no poisoned Destroy/Free or Unmap without successful mapping (hooks never forward these invalid calls)')


def d(p, off):
    return U.from_address(p + off).value


def q(p, off):
    return Q.from_address(p + off).value


TEXTURE = bytes([11, 79, 157, 7, 211, 23, 69, 31, 37, 181, 13, 47, 251, 107, 227, 63])
CLEAR = 0x7B47535B  # alpha123, different from every texture alpha and255.


class Session:
    def __init__(self, api, width=4, height=4):
        self.api = api
        api.fault(0, 1)
        self.base = (Q * 512)()
        self.sidecar = (Q * 256)()
        self.owner = (Q * 512)()
        self.bp, self.sp, self.rp = map(C.addressof, (self.base, self.sidecar, self.owner))
        self.name = C.create_unicode_buffer('Boom_OriginalBlit_' + uuid4().hex)
        self.title = C.create_unicode_buffer('Own hidden ASM original blit validation')
        self.window = W.Config(0x46435757, 1, 64, 0, C.addressof(self.name), len(self.name.value), 96,
                               C.addressof(self.title), len(self.title.value), 96, 0, 0)
        self.config = (Q * 8)()
        C.memmove(self.config, struct.pack('<4IQ10I', 0x46434B56, 1, 64, 0, C.addressof(self.window), 0x402000, 2, 2, 1, 6, 0, 0, 0, 0, 0), 64)
        self.texture = (C.c_ubyte * len(TEXTURE)).from_buffer_copy(TEXTURE)
        self.bl_config = (Q * 8)()
        C.memmove(self.bl_config, struct.pack('<8IQQIIQ', 0x31434242, 1, 64, 0, 2, 2, width, height,
                                              C.addressof(self.texture), len(TEXTURE), 0x7F, 1, 0), 64)
        self.width, self.height = width, height
        check(api.bc('init', self.bp) == 0 and api.bc('open', self.bp, self.config) == 0, 'real hardware Vulkan Base2 own hidden HWND')
        check(api.low('init', self.sp, self.bp) == 0 and api.low('attach', self.sp) == 0, 'actual644 public attachment')
        check(api.call('init', self.rp, self.sp, api.pool) == 0, 'zero fixed renderer/source pool init')
        self.closed = False

    def status(self):
        out = Guard(128)
        check(self.api.call('status', self.rp, out.address, 128) == 0, 'public renderer Status128')
        out.check()
        check(struct.unpack_from('<3I', out.raw()) == (0x31515342, 1, 128), 'renderer status header')
        return dict(state=d(out.address, 12), status=d(out.address, 16), stage=d(out.address, 20), Vk=C.c_int32(d(out.address, 24)).value,
                    first=d(out.address, 28), cleanup=d(out.address, 32), lost=d(out.address, 36), child=q(out.address, 40),
                    session=q(out.address, 48), generation=q(out.address, 56), width=d(out.address, 64), height=d(out.address, 68),
                    pixels=d(out.address, 80), texture_layout=d(out.address, 84), own_layout=d(out.address, 88), pending=d(out.address, 92),
                    phase=d(out.address, 96), submitted=d(out.address, 100), read_ready=d(out.address, 104), draws=q(out.address, 112))

    def lower_status(self):
        out = Guard(128)
        check(self.api.low('status', self.sp, out.address, 128) == 0, 'public lower status')
        out.check()
        return dict(state=d(out.address, 12), children=d(out.address, 40), phase=d(out.address, 44), lost=d(out.address, 36),
                    frame=q(out.address, 80), completed=q(out.address, 88), aborted=q(out.address, 96), outcome=d(out.address, 120), HWND=q(out.address, 104))

    def open(self, expected=0):
        rc = self.api.call('open', self.rp, self.bl_config)
        check(rc == expected, 'renderer open: ' + repr((rc, expected, self.status())))
        return rc

    def draw(self, expected=0):
        rc = self.api.call('draw', self.rp, CLEAR)
        check(rc == expected, 'original SPIRV quad draw/end: ' + repr((rc, expected, self.status(), self.lower_status())))
        return rc

    def pixels(self):
        size = 4 * self.width * self.height
        out = Guard(size)
        check(self.api.call('read', self.rp, out.address, size) == 0, 'completed legal own-image readback')
        out.check()
        pixels = out.raw()
        for y in range(self.height):
            sy = int((self.height - y - 0.5) * 2 / self.height)
            for x in range(self.width):
                sx = int((x + 0.5) * 2 / self.width)
                expected = TEXTURE[(sy * 2 + sx) * 4:(sy * 2 + sx) * 4 + 3]
                actual = pixels[(y * self.width + x) * 4:(y * self.width + x) * 4 + 4]
                check(all(abs(a-b) <= 1 for a, b in zip(actual[:3], expected)) and actual[3] == 123,
                      'original asymmetric nearest RGB/negative viewport rows/LOAD preserved alpha: ' + repr((x, y, list(actual), list(expected))))
        return dict(width=self.width, height=self.height, pixels_hex=pixels.hex(), destination_alpha=123,
                    source_alphas=[7, 31, 47, 63], readback_is_presented_image=False)

    def close(self):
        check(self.api.call('close', self.rp) == 0 and self.api.call('close', self.rp) == 0, 'renderer resources closed/repeated close')
        check(self.status()['state'] == 4 and self.status()['child'] == 0 and self.lower_status()['children'] == 0, 'child released last, no live GPU child')
        hwnd = self.lower_status()['HWND']
        check(self.api.low('close', self.sp) == 0 and self.api.bc('close', self.bp) == 0, 'public lower detach/base complete close')
        check(not fn(C.WinDLL('user32.dll'), 'IsWindow', C.c_int, P)(hwnd), 'same hidden HWND destroyed last')
        self.api.no_poison_cleanup()
        self.closed = True


def inputs(candidate, verification):
    c, v = json.loads(Path(candidate).read_text()), json.loads(Path(verification).read_text())
    check(v['verified'] and v['complete_COFF_equal'] and v['complete_PE_byte_equal'] and v['candidate'] == S.artifact(candidate), 'exact production source/COFF/PE pair')
    check(c['abi'] == S.ABI and c['opaque_lower_fields_accessed'] is False and c['original_SPIRV_bytes_unchanged'] is True and len(c['units']) == 1, 'finite original child boundary')
    for ref in c['inputs']:
        S.checked(ref)
    for unit in c['units'] + c['lower_units']:
        for key in ('assembly', 'object', 'canonical_assembly', 'canonical_object'):
            S.checked(unit[key])
    for key in ('source_model', 'shader_manifest', 'lower_candidate', 'lower_verification', 'actual_image', 'canonical_image'):
        S.checked(c[key])
    return c


FIX_EXPORTS = {'fixture_blf_' + name for name in ('configure', 'fault', 'fault_mode', 'fault_calls', 'wait_calls', 'draw_calls', 'draw_shape_error',
    'poison_calls', 'failure_output_calls', 'poison_destroy_calls', 'poison_unmap_calls', 'last_output')}


def build_fixture(out, c):
    out.mkdir()
    reader = module('original_blit_fixture_COFF', ROOT / 'scripts/jimage-owner-candidate.py')
    source = ROOT / 'tests/fixtures/vulkan_blit_screen.asm'
    before = S.artifact(source)
    rows, images = [], []
    lower = json.loads(Path(c['lower_candidate']['path']).read_text())
    for mode in ('actual', 'canonical'):
        p = out / mode
        p.mkdir()
        a, o, image = p / 'fixture.asm', p / 'fixture.obj', p / 'original-blit-native.dll'
        S.save(a, source.read_text())
        V.execute([V.TOOLS/'ml64.exe', '/nologo', '/c', '/Fo'+str(o), a], p/'assembler.log')
        key = 'object' if mode == 'actual' else 'canonical_object'
        exports = S.EXPORTS | L.EXPORTS | (L.LEGACY_EXPORTS if lower['legacy_signature_bridge'] else set()) | FIX_EXPORTS
        V.execute([V.TOOLS/'link.exe', '/NOLOGO', '/DLL', '/NOENTRY', '/MACHINE:X64', '/NODEFAULTLIB', '/INCREMENTAL:NO', '/DYNAMICBASE', '/NXCOMPAT', '/BREPRO',
                   '/OUT:'+str(image), c['units'][0][key]['path'], *[u[key]['path'] for u in c['lower_units']], o,
                   *[V.SDK/(n+'.lib') for n in ('kernel32', 'user32')], *['/EXPORT:'+n for n in sorted(exports)]], p/'linker.log')
        rows.append(dict(assembly=S.artifact(a), object=S.artifact(o), facts=reader.normalized_coff(o)))
        images.append(S.artifact(image))
    check(rows[0]['facts'] == rows[1]['facts'] and Path(images[0]['path']).read_bytes() == Path(images[1]['path']).read_bytes(), 'whole controlled fixture COFF/PE pair')
    check(before == S.artifact(source), 'fixture source unchanged')
    return S.save(out/'verification.json', dict(verified=True, complete_COFF_equal=True, complete_PE_equal=True, production_object=c['units'][0]['object'],
        helper_source=before, actual_unit={k:v for k,v in rows[0].items() if k!='facts'}, canonical_unit={k:v for k,v in rows[1].items() if k!='facts'},
        actual_image=images[0], canonical_image=images[1], no_production_source_or_dispatch_patched=True, test_only=True))


def checked_fixture(proof, c):
    f = json.loads(Path(proof).read_text())
    check(f['verified'] and f['complete_COFF_equal'] and f['complete_PE_equal'] and f['production_object'] == c['units'][0]['object'] and
          f['helper_source'] == S.artifact(ROOT/'tests/fixtures/vulkan_blit_screen.asm'), 'exact current controlled fixture/production pair')
    for key in ('actual_image', 'canonical_image', 'helper_source'):
        S.checked(f[key])
    for key in ('actual_unit', 'canonical_unit'):
        for ref in f[key].values():
            S.checked(ref)
    return f


def worker(candidate, verification, fixture, output):
    c = inputs(candidate, verification)
    f = checked_fixture(fixture, c)
    api = Api(f['actual_image']['path'])
    cases, owners = [], []
    started = time.monotonic()
    def run(name, body):
        detail = body() or {}
        cases.append(dict(name=name, verified=True, details=detail))
        Path(output).with_name('progress.json').write_text(json.dumps(cases, indent=2)+'\n')
    def session(**kwargs):
        obj = Session(api, **kwargs)
        owners.append(obj)
        return obj
    def basic():
        s = session()
        s.open()
        st = s.status()
        check(st['state'] == 2 and st['texture_layout'] == st['own_layout'] == st['read_ready'] == 0 and s.lower_status()['children'] == 1, 'open allocates no GPU upload or fake pixels')
        draws = U.in_dll(api.dll, 'fixture_blf_draw_calls').value
        s.draw()
        detail = s.pixels()
        check(U.in_dll(api.dll, 'fixture_blf_draw_calls').value - draws == 2 and U.in_dll(api.dll, 'fixture_blf_draw_shape_error').value == 0,
              'actual VkCmdDrawIndexed count6/instance1 for own and swap targets')
        check(s.status()['texture_layout'] == 5 and s.status()['own_layout'] == 2 and s.status()['draws'] == 1 and s.lower_status()['completed'] == 1, 'completion commits real texture/layout/readback')
        s.draw()
        check(s.pixels() == detail and s.status()['draws'] == 2, 'second draw uses immutable already-uploaded texture and preserved row/alpha contract')
        s.close()
        return dict(detail, original_quad_vertices=4, stride=12, indices=[0,1,2,2,3,0], actual_swapchain_draw_present=True, Java_draw=False)
    run('original_SPIRV_quad_descriptor_asymmetric_RGB_alpha_and_rows', basic)

    def inputs_guard():
        s = session()
        old = s.bl_config[6]
        # flags and sampler share this nativeQWORD; unsupported blend state.
        s.bl_config[6] = (1 << 32) | 0x7E
        check(s.open(50) == 50 and s.lower_status()['children'] == 0, 'unsupported source state rejected before acquiring child')
        s.bl_config[6] = old
        s.bl_config[5] = len(TEXTURE) - 1
        check(s.open(87) == 87 and s.lower_status()['children'] == 0, 'source span exact byte extent rejected')
        s.bl_config[5] = len(TEXTURE)
        s.open()
        result = []
        def foreign():
            out = Guard(128)
            before = out.raw()
            result.append((api.call('status', s.rp, out.address, 128), out.raw() == before))
        t = threading.Thread(target=foreign)
        t.start(); t.join(5)
        check(not t.is_alive() and result == [(1444, True)], 'creating OS thread, failed output unchanged')
        copied = (Q*512).from_buffer_copy(C.string_at(s.rp, 4096))
        out = Guard(128)
        check(api.call('status', copied, out.address, 128) == 13, 'copied native owner cannot acquire source identity')
        s.draw()
        check(api.call('read', s.rp, s.rp+256, 64) == 87, 'output cannot alias owned renderer/resources')
        s.close()
    run('source_state_span_fixed_address_thread_and_output_guards', inputs_guard)

    def pipeline_failure():
        s = session()
        api.fault(9, 1)
        s.open(31)
        check(api.injected() == 1 and s.status()['state'] == 5 and s.lower_status()['children'] == 1, 'pipeline failure retains real allocated-resource child for explicit rollback')
        api.output_failure(s.rp, poison=False)
        s.close()
    run('not_created_pipeline_failure_explicit_complete_rollback', pipeline_failure)

    def aborted_recording():
        details = []
        for mode in (10, 8, 3):
            s = session()
            s.open()
            api.fault(mode, 1)
            s.draw(31)
            st = s.status()
            check(api.injected() == 1 and st['pending'] == 1 and st['submitted'] == 0 and st['texture_layout'] == st['own_layout'] == 0, 'recorded/not-enqueued work does not commit layouts')
            check(api.call('close', s.rp) == 170, 'pending recording/submit failure keeps all child resources')
            check(api.call('abort', s.rp) == 0 and s.status()['texture_layout'] == s.status()['own_layout'] == 0 and s.status()['draws'] == 0,
                  'real pre-submit abort leaves both original old layouts and no successful draw')
            if mode == 10:
                api.output_failure(s.rp)
                api.fault(0, 1)  # Checked cleanup; allow later legitimate map/unmap.
            s.draw()
            s.pixels()
            s.close()
            details.append(dict(mode=mode, executed_first_recording=False, real_retry_pixels=True))
        return dict(controlled_failures=details)
    run('unsubmitted_create_EndCommand_submit_abort_layouts_and_real_retry', aborted_recording)

    def submit_resume():
        s = session()
        s.open()
        api.fault(3, 1)
        s.draw(31)
        draws = U.in_dll(api.dll, 'fixture_blf_draw_calls').value
        check(api.call('resume', s.rp) == 0, 'not-enqueued submit retries existing ended command buffer')
        check(U.in_dll(api.dll, 'fixture_blf_draw_calls').value == draws, 'resume did not re-record quad or texture transitions')
        s.pixels()
        s.close()
    run('resume_ended_command_without_duplicate_recording_or_upload', submit_resume)

    def timeout_resume():
        s = session()
        s.open()
        api.fault(5, 2)  # draw also owns acquire wait1; submit wait is2.
        s.draw(1460)
        st = s.status()
        check(st['pending'] == st['submitted'] == 1 and st['texture_layout'] == st['own_layout'] == st['read_ready'] == 0, 'submitted alone does not publish completed layouts/pixels: ' + repr(st))
        out = Guard(64)
        before = out.raw()
        check(api.call('read', s.rp, out.address, 64) == 5023 and out.raw() == before and api.call('close', s.rp) == 170, 'timeout preserves frame/resources and no partial pixel output')
        check(api.call('resume', s.rp) == 0, 'real submit fence retry and present completion')
        s.pixels()
        s.close()
    run('real_submit_completion_timeout_retains_child_then_resumes', timeout_resume)

    def submitted_abort():
        details = []
        for mode, nth in ((4, 1), (5, 3)):
            s = session()
            s.open()
            api.fault(mode, nth)
            s.draw(31 if mode == 4 else 1460)
            check(s.status()['submitted'] == 1 and s.status()['texture_layout'] == 0, 'GPU submission tracked but no premature layout commit')
            check(api.call('abort', s.rp) == 0, 'drain render signal or complete already-enqueued present')
            st = s.status()
            check(st['texture_layout'] == 5 and st['own_layout'] == 2 and st['read_ready'] == st['draws'] == 0 and st['pending'] == 0,
                  'settled actual GPU work commits layouts, abort does not claim successful draw/readback')
            s.draw()
            s.pixels()
            s.close()
            details.append(dict(mode=mode, own_image_pixels_published_by_abort=False))
        return dict(controlled_failures=details)
    run('present_OOM_and_present_timeout_abort_layout_commit_after_completion', submitted_abort)

    def stale_external_frame():
        details = []
        for submitted in (False, True):
            s = session()
            s.open()
            api.fault(5 if submitted else 8, 2 if submitted else 1)
            s.draw(1460 if submitted else 31)
            old = s.lower_status()
            child = s.status()['child']
            if submitted:
                check(api.low('end', s.sp, old['frame']) == 0, 'external public consumer completes old accurately bound frame')
            else:
                check(api.low('abort', s.sp, child) == 0, 'external public consumer cancels old unsubmitted frame')
            new = Guard(128)
            check(api.low('begin', s.sp, child, new.address, 128) == 0, 'external same-child new frame uses fresh lower generation')
            new.check()
            token = q(new.address, 24)
            check(token != old['frame'], 'actual fresh frame generation')
            check(api.call('resume', s.rp) == 13 and api.call('abort', s.rp) == 13 and
                  s.lower_status()['frame'] == token and s.lower_status()['phase'] == 3,
                  'stale renderer neither resumes nor aborts newer same-child frame')
            check(s.status()['texture_layout'] == s.status()['own_layout'] == s.status()['draws'] == s.status()['read_ready'] == 0,
                  'external completion/new phase cannot commit this renderer metadata or pixels')
            check(api.call('close', s.rp) == 170, 'stale renderer retains resources while another public frame is active')
            check(api.low('abort', s.sp, child) == 0, 'external new-frame owner settles its own actual lease')
            s.close()
            details.append(dict(old_graphics_submitted=submitted, new_frame_not_consumed=True, close_after_public_same_epoch_quiescence=True))
        return dict(scenarios=details)
    run('stale_external_consumer_and_new_same_child_frame_not_consumed_or_committed', stale_external_frame)

    def unknown_same_token_record():
        details = []
        for mode, expected, intent in ((5, 1460, 1), (10, 31, 3)):
            s = session()
            s.open()
            api.fault(mode, 1)
            s.draw(expected)
            child, token = s.status()['child'], s.lower_status()['frame']
            check(s.status()['phase'] == intent and token, 'actual pending begin/failed record retains canonical token')
            if intent == 1:
                frame = Guard(128)
                check(api.low('begin', s.sp, child, frame.address, 128) == 0 and q(frame.address, 24) == token,
                      'external public caller resumes same pending acquire into its own recording')
            api.fault(5, 1)
            check(api.low('end', s.sp, token) == 1460 and s.lower_status()['phase'] == 4, 'external same-token minimal command submits, does not contain complete renderer record')
            check(api.call('abort', s.rp) == 13 and s.lower_status()['frame'] == token and s.status()['texture_layout'] == s.status()['own_layout'] == 0,
                  'same token submission without complete renderer intent is not layout evidence or permission to consume external recording')
            check(api.call('close', s.rp) == 170, 'unknown recording resources held until external owner settles')
            check(api.low('abort', s.sp, child) == 0, 'external exact recording settled through public lower')
            s.close()
            details.append(dict(intent=intent, unproven_layouts_never_committed=True))
        return dict(scenarios=details)
    run('same_token_external_submit_requires_complete_renderer_record_intent', unknown_same_token_record)

    def lost():
        s = session()
        s.open()
        api.fault(6, 2)  # after the real submit fence, before any presentation.
        s.draw(31)
        check(s.status()['lost'] == 1 and s.status()['read_ready'] == 0, 'controlled lost only after real completed submit, no poisoned pixels')
        check(api.call('abort', s.rp) == 0 and s.status()['draws'] == 0, 'lost retirement never successful original draw')
        s.close()
        old_generation = s.status()['generation']
        check(api.bc('open', s.bp, s.config) == 0 and api.low('attach', s.sp) == 0, 'real Base close/open same Sidecar admitted new healthy device')
        s.closed = False
        api.fault(9, 1)
        s.open(31)
        check(api.injected() == 1 and s.status()['lost'] == 0 and s.status()['generation'] > old_generation and
              s.status()['state'] == 5, 'healthy new child then pipeline failure does not retain previous device lost bit')
        s.close()
        return dict(real_GPU_fence_success_before_injected_loss=True, physical_driver_device_loss=False, no_queued_present_before_injection=True,
                    real_device_reopen_then_initialization_failure_loss_reset=True)
    run('controlled_completed_submit_lost_keeps_and_closes_all_child_resources', lost)

    def poisoned_open_outputs():
        # Every ordinary publication path, including both allocator helpers,
        # both image/view/buffer/module/RenderPass outputs. DS is the NULL rule.
        params = [(12,1),(12,2),(13,1),(13,2),(13,3),(13,4),(14,1),(14,2),(15,1),(15,2),
                  (16,1),(17,1),(17,2),(18,1),(19,1),(20,1),(21,1),(21,2),(11,1),(10,1),(22,1)]
        details = []
        for mode, nth in params:
            s = session()
            api.fault(mode, nth)
            s.open(31)
            check(api.injected() == 1 and s.status()['state'] == 5 and s.status()['pending'] == 0, 'own initialization failure retains only successful resources, never queues GPU work')
            api.output_failure(s.rp, poison=mode != 22)
            s.close()
            details.append(dict(mode=mode, occurrence=nth, error_output='NULL' if mode == 22 else 'poison', invalid_cleanup_calls=0))
        return dict(only_renderer_calls_after_successful_lower_open=True, scenarios=details)
    run('ordinary_owned_create_allocate_map_error_poison_and_descriptor_NULL_rollback', poisoned_open_outputs)

    def poisoned_draw_view():
        s = session()
        s.open()
        api.fault(14, 1)
        s.draw(31)
        api.output_failure(s.rp)
        check(s.status()['pending'] == 1 and api.call('close', s.rp) == 170, 'failed transient view preserves real acquire/lease')
        check(api.call('abort', s.rp) == 0 and s.status()['texture_layout'] == s.status()['own_layout'] == 0, 'unsubmitted poisoned-view failure does not commit layouts')
        api.no_poison_cleanup()
        api.fault(0, 1)
        s.draw()
        s.pixels()
        s.close()
    run('transient_view_error_poison_actual_abort_then_original_draw_retry', poisoned_draw_view)

    def poisoned_read_map():
        s = session()
        s.open()
        s.draw()
        out = Guard(64)
        before = out.raw()
        api.fault(11, 1)
        check(api.call('read', s.rp, out.address, 64) == 31 and out.raw() == before, 'failed map poison publishes no pixels')
        api.output_failure(s.rp)
        s.close()
        return dict(invalid_Unmap_calls=0, output_before_after_equal=True, poisoned_pointer_not_published=True)
    run('completed_owned_image_map_error_poison_no_Unmap_or_partial_pixels', poisoned_read_map)

    check(all(s.closed for s in owners), 'every renderer/child/lower/device/hidden window closed')
    S.save(output, dict(verified=True, production_candidate=S.artifact(candidate), production_verification=S.artifact(verification), production_object=c['units'][0]['object'],
        fixture_verification=S.artifact(fixture), cases=cases, case_count=len(cases), requests=api.requests, all_owners_closed=True,
        actual_original_SPIRV_used=True, actual_original_four_POSITION_six_indices=True, RGB_only_LOAD_alpha_preserved=True,
        negative_viewport_asymmetric_rows_verified=True, own_target_pixels_not_presented_pixels=True, actual_swapchain_original_indexed_draw_present=True,
        no_private_lower_or_Base_fields_accessed=True, controlled_faults_not_physical_device_loss=True,
        all_own_error_output_publication_and_poison_cleanup_checked=True, inherited_lower_create_map_error_paths_covered=False,
        NoShowWindow_desktop_input_accounts_Guest_Git=True, original_Java_draw=False, full_game_ready=False, elapsed_seconds=time.monotonic()-started))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for n in ('candidate', 'verification', 'output'):
        p.add_argument('--'+n, type=Path, required=True)
    p.add_argument('--fixture', type=Path)
    p.add_argument('--reuse-fixture', type=Path)
    p.add_argument('--worker', action='store_true')
    p.add_argument('--validate-inputs-only', action='store_true')
    a = p.parse_args()
    c = inputs(a.candidate, a.verification)
    if a.validate_inputs_only:
        if a.fixture:
            checked_fixture(a.fixture, c)
        print(json.dumps(dict(verified=True, candidate=S.artifact(a.candidate))))
        return
    if a.worker:
        worker(a.candidate, a.verification, a.fixture, a.output)
        return
    out = a.output.resolve()
    check(any(out.is_relative_to(ROOT/n) for n in ('.boom', 'dist')) and not out.exists(), 'fresh ignored project output')
    out.mkdir(parents=True)
    before = [S.artifact(p) for p in (__file__, ROOT/'tests/fixtures/vulkan_blit_screen.asm', a.candidate, a.verification)] + c['inputs']
    try:
        if a.reuse_fixture:
            checked_fixture(a.reuse_fixture, c)
            fixture = S.artifact(a.reuse_fixture)
            before.append(fixture)
        else:
            fixture = build_fixture(out/'fixture', c)
        cmd = [sys.executable, str(Path(__file__).resolve()), '--candidate', str(a.candidate.resolve()), '--verification', str(a.verification.resolve()),
               '--output', str(out/'verification.json'), '--fixture', fixture['path'], '--worker']
        S.save(out/'native-command.json', cmd)
        with (out/'native.log').open('xb') as f:
            z = subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT, timeout=90, creationflags=subprocess.CREATE_NO_WINDOW)
        check(z.returncode == 0, 'owned native worker failed: '+str(out/'native.log'))
        check(before == [S.artifact(r['path']) for r in before], 'native production/source inputs unchanged')
        S.save(out/'inputs-before-after.json', dict(verified=True, inputs=before, all_equal=True, native=S.artifact(out/'verification.json')))
        n = json.loads((out/'verification.json').read_text())
        print(json.dumps(dict(verification=S.artifact(out/'verification.json'), case_count=n['case_count'], requests=n['requests'])))
    except BaseException as e:
        S.save(out/'first-failure.json', dict(error=repr(e), traceback=traceback.format_exc()))
        raise


if __name__ == '__main__':
    main()
