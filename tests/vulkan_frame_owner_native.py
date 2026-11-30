"""Native V2 frame leases on own hidden HWNDs; controlled renderer, no game frame.

The production object is linked unchanged. A test-only loader delegate injects
not-enqueued failures, or a result after a real successful fence wait. The real
swapchain is cleared/presented; separate owned-image pixels are read back.
"""
import argparse
import ctypes as C
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import threading
import time
import traceback
from uuid import uuid4

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
P, U, Q = C.c_void_p, C.c_uint32, C.c_uint64


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


S = module('vulkan_frame_source', ROOT / 'scripts/vulkan-frame-owner-source.py')
B = module('vulkan_frame_original_build_tools', ROOT / 'scripts/vulkan-render-owner-source.py')
W = module('vulkan_frame_original_window_config', ROOT / 'tests/win32_window_owner_native.py')


def check(value, message):
    if not value:
        raise AssertionError(message)


def function(dll, name, result, *args):
    call = getattr(dll, name)
    call.restype, call.argtypes = result, args
    return call


def dword(address, offset):
    return U.from_address(address + offset).value


def qword(address, offset):
    return Q.from_address(address + offset).value


class Guarded:
    def __init__(self, size):
        self.size = size
        self.storage = (Q * (size // 8 + 2))()
        self.storage[0], self.storage[-1] = 0x123456789ABCDEF0, 0x0FEDCBA987654321
        self.address = C.addressof(self.storage) + 8
        C.memset(self.address, 0xA5, size)

    def bytes(self):
        return C.string_at(self.address, self.size)

    def guards(self):
        check((self.storage[0], self.storage[-1]) == (0x123456789ABCDEF0, 0x0FEDCBA987654321), 'bounded public output guards')


class Api:
    def __init__(self, image):
        self.dll = C.WinDLL(str(image))
        self.requests = 0
        self.base = {name: function(self.dll, S.BASE_PREFIX + name, U, *args) for name, args in
                     dict(init=[P], open=[P, P], clear_read=[P, U, P], present=[P, U], pump=[P, U], close=[P]).items()}
        self.control = {name: function(self.dll, S.CONTROL_PREFIX + name, U, *args) for name, args in
                        dict(init=[P, P], attach=[P], child_acquire=[P, P, U], child_release=[P, Q],
                             begin=[P, Q, P, U], end=[P, Q], abort=[P, Q], close=[P], status=[P, P, U], pump=[P, U]).items()}
        self.record = function(self.dll, 'fixture_vf_record', U, P, P, P, U)
        self.read = function(self.dll, 'fixture_vf_read', U, P, P)
        self.destroy = function(self.dll, 'fixture_vf_destroy', U, P)
        self.fault = function(self.dll, 'fixture_vf_fault', None, U, U)
        system = C.WinDLL('kernel32.dll')
        function(self.dll, 'fixture_vf_configure', None, P)(C.cast(system.GetProcAddress, P).value)

    def call(self, name, *args):
        self.requests += 1
        return self.control[name](*args)

    def base_call(self, name, *args):
        self.requests += 1
        return self.base[name](*args)

    def injected(self):
        return U.in_dll(self.dll, 'fixture_vf_fault_calls').value


class Base:
    def __init__(self, api, address=None):
        self.api = api
        self.storage = None if address is not None else (Q * 512)()
        self.address = address if address is not None else C.addressof(self.storage)
        self.name = C.create_unicode_buffer('Boom_Frame_V2_' + uuid4().hex)
        self.title = C.create_unicode_buffer('Own hidden ASM Vulkan frame fixture')
        self.window = W.Config(0x46435757, 1, 64, 0, C.addressof(self.name), len(self.name.value), 96,
                               C.addressof(self.title), len(self.title.value), 96, 0, 0)
        self.config = (Q * 8)()
        C.memmove(C.addressof(self.config), struct.pack('<4IQ10I', 0x46434B56, 1, 64, 0,
                  C.addressof(self.window), 0x402000, 2, 2, 1, 6, 0, 0, 0, 0, 0), 64)
        if address is None:
            check(api.base_call('init', self.address) == 0, 'zero Base4096 ABI2 init')

    def open(self):
        rc = self.api.base_call('open', self.address, self.config)
        check(rc == 0, 'real hardware Vulkan Base2 open: ' + repr((rc, dword(self.address, 28), C.c_int32(dword(self.address, 32)).value)))
        check(dword(self.address, 4) == 2 and dword(self.address, 12) == 2, 'explicit ready Base ABI2')
        return self

    def close(self):
        check(self.api.base_call('close', self.address) == 0, 'real Base2 complete close')
        check(dword(self.address, 12) == 4 and dword(self.address, 20) == 0 and dword(self.address, 256) == 0, 'closed Base2, no pending work')
        check(all(qword(self.address, at) == 0 for at in (56, 72, 80, 88, 96, 104, 112, 120, 128, 136,
              144, 152, 160, 168, 176, 184, 192, 200, 208, 1952, 1960, 2432, 2440)), 'all loader/GPU/HWND/attachment handles closed')
        check(all(qword(self.address, at) == 0 for at in range(2112, 2368, 8)) and
              all(dword(self.address, at) == 0 for at in range(2368, 2432, 4)), 'all per-image synchronization resources closed')


class Sidecar:
    def __init__(self, api, base):
        self.api, self.base = api, base
        self.storage = (Q * 256)()
        self.address = C.addressof(self.storage)
        check(api.call('init', self.address, base.address) == 0, 'zero Sidecar2048 init')
        check(api.call('attach', self.address) == 0, 'actual Base2 attachment')

    def status(self):
        output = Guarded(128)
        check(self.api.call('status', self.address, output.address, 128) == 0, 'public read-only Status128')
        output.guards()
        check(struct.unpack_from('<3I', output.bytes()) == (0x32514B56, 2, 128), 'status header')
        return dict(state=dword(output.address, 12), status=dword(output.address, 16), stage=dword(output.address, 20),
                    Vk=C.c_int32(dword(output.address, 24)).value, first=dword(output.address, 28), cleanup=dword(output.address, 32),
                    lost=dword(output.address, 36), children=dword(output.address, 40), phase=dword(output.address, 44),
                    image=dword(output.address, 48), needs_close=dword(output.address, 52), acquire=dword(output.address, 56),
                    render=dword(output.address, 60), session=qword(output.address, 64), child=qword(output.address, 72),
                    frame=qword(output.address, 80), completed=qword(output.address, 88), aborted=qword(output.address, 96),
                    HWND=qword(output.address, 104), base_generation=qword(output.address, 112), outcome=dword(output.address, 120),
                    flags=dword(output.address, 124))

    def acquire(self):
        output = Guarded(768)
        check(self.api.call('child_acquire', self.address, output.address, 768) == 0, 'renderer child lease')
        output.guards()
        check(struct.unpack_from('<4I', output.bytes()) == (0x32444B56, 2, 768, 0), 'DeviceSnapshot768 header')
        check(qword(output.address, 16) == self.address and qword(output.address, 48) != 0 and
              dword(output.address, 92) >= 0x402000 and dword(output.address, 96) in (1, 2) and
              dword(output.address, 100) == 1, 'public capability identifies actual hardware Vulkan1.2/maintenance1')
        return output

    def begin(self, child, expected=0):
        output = Guarded(128)
        before = output.bytes()
        rc = self.api.call('begin', self.address, child, output.address, 128)
        check(rc == expected, 'begin status: ' + repr((rc, expected, self.status())))
        output.guards()
        if rc:
            check(output.bytes() == before, 'failed begin publishes no frame output')
        else:
            check(struct.unpack_from('<4I', output.bytes()) == (0x32464B56, 2, 128, 1), 'FrameLease128 header')
            check(qword(output.address, 16) == self.address and qword(output.address, 32) == child and
                  dword(output.address, 72) == dword(output.address, 76) == 2, 'canonical public COLOR_ATTACHMENT frame')
        return output

    def end(self, frame, expected=0):
        rc = self.api.call('end', self.address, qword(frame.address, 24))
        check(rc == expected, 'end status: ' + repr((rc, expected, self.status())))

    def abort(self, child, expected=0):
        rc = self.api.call('abort', self.address, child)
        check(rc == expected, 'abort status: ' + repr((rc, expected, self.status())))

    def release(self, child):
        check(self.api.call('child_release', self.address, child) == 0, 'renderer child released after GPU/child resources')

    def close(self):
        check(self.api.call('close', self.address) == 0, 'Sidecar detach close')
        check(self.status()['state'] == 4, 'detached state; HWND lifetime still belongs to base/gateway')


def load_inputs(candidate, verification):
    c = json.loads(Path(candidate).read_text())
    v = json.loads(Path(verification).read_text())
    check(v.get('verified') is True and v.get('complete_COFF_equal') is True and v.get('complete_PE_byte_equal') is True and
          v.get('complete_original_source_inverse') is True and v.get('inputs_before_after_equal') is True, 'exact V2 production source/COFF/PE proof')
    check(v['candidate'] == S.artifact(candidate) and c['abi'] == S.ABI, 'candidate/source ABI exact identity')
    check(c['legacy_signature_bridge'] is True and c['old635_Vulkan_object_linked'] is False and c['old_Win32_object_reused'] is True,
          'explicit ABI2-only composition with legacy signatures for compatibility slice')
    for r in c['inputs']:
        S.checked(r)
    check([u['role'] for u in c['units']] == ['vulkan-graphics-frame-owner-v2', 'win32-hidden-window-owner'], 'only new V2 core plus unchanged Win32')
    for u in c['units']:
        for key in ('assembly', 'object', 'canonical_assembly', 'canonical_object'):
            S.checked(u[key])
    for key in ('actual_image', 'canonical_image', 'source_inverse'):
        S.checked(c[key])
    return c, v


def checked_fixture(proof, c, *, gateway=False):
    f = json.loads(Path(proof).read_text())
    check(f.get('verified') is True and f.get('complete_COFF_equal') is True and f.get('complete_PE_equal') is True and
          f.get('production_object') == c['units'][0]['object'], 'fixture proof must bind this exact production object')
    S.checked(f['actual_image'])
    S.checked(f['canonical_image'])
    if not gateway:
        check(f['production_object_unmodified'] is True and f['private_owner_dispatch_writes'] is False and
              f['helper_source'] == S.artifact(ROOT / 'tests/fixtures/vulkan_frame_owner.asm'), 'current controlled helper/source boundary')
        for name in ('actual_unit', 'canonical_unit'):
            for ref in f[name].values():
                S.checked(ref)
    else:
        check(f['old635_Vulkan_object_linked'] is False and f['old638_sources_changed'] is False and
              f['production_Java_adapter_installed'] is False, 'explicit limited638 integration boundary')
        for name in ('gateway_candidate', 'gateway_verification', 'gateway_fixture', 'runtime', 'runtime_import_library', 'kernel'):
            S.checked(f[name])
        for ref in f['reused_helpers']:
            S.checked(ref)
    return f


FIXTURE_EXPORTS = {'fixture_vf_' + x for x in ('record', 'read', 'destroy', 'configure', 'fault', 'fault_mode', 'fault_calls', 'wait_calls',
    'reentry_configure', 'subclass', 'reentry_calls', 'reentry_status', 'reentry_pump', 'reentry_child', 'reentry_flags')}


def build_fixture(out, c):
    out.mkdir()
    source = ROOT / 'tests/fixtures/vulkan_frame_owner.asm'
    before = S.artifact(source)
    reader = module('frame_native_complete_COFF', ROOT / 'scripts/jimage-owner-candidate.py')
    pairs, images, units = [], [], []
    libs = [B.SDK / (name + '.lib') for name in ('kernel32', 'user32', 'comctl32')]
    for mode in ('actual', 'canonical'):
        p = out / mode
        p.mkdir()
        a, o, image = p / 'fixture.asm', p / 'fixture.obj', p / 'frame-native.dll'
        S.save(a, source.read_text())
        B.execute([B.TOOLS / 'ml64.exe', '/nologo', '/c', '/Fo' + str(o), a], p / 'assembler.log')
        key = 'object' if mode == 'actual' else 'canonical_object'
        exports = S.EXPORTS | S.LEGACY_EXPORTS | FIXTURE_EXPORTS
        B.execute([B.TOOLS / 'link.exe', '/NOLOGO', '/DLL', '/NOENTRY', '/MACHINE:X64', '/NODEFAULTLIB', '/INCREMENTAL:NO', '/DYNAMICBASE', '/NXCOMPAT',
                   '/BREPRO', '/OUT:' + str(image), *[u[key]['path'] for u in c['units']], o, *libs,
                   *['/EXPORT:' + name for name in sorted(exports)]], p / 'linker.log')
        pairs.append(reader.normalized_coff(o))
        images.append(S.artifact(image))
        units.append(dict(assembly=S.artifact(a), object=S.artifact(o)))
    check(pairs[0] == pairs[1] and Path(images[0]['path']).read_bytes() == Path(images[1]['path']).read_bytes(), 'whole controlled fixture COFF/PE pair')
    check(before == S.artifact(source), 'fixture source unchanged')
    return S.save(out / 'verification.json', dict(verified=True, complete_COFF_equal=True, complete_PE_equal=True,
        helper_source=before, production_object=c['units'][0]['object'], production_object_unmodified=True,
        actual_unit=units[0], canonical_unit=units[1], actual_image=images[0], canonical_image=images[1],
        private_owner_dispatch_writes=False, not_enqueued_call_or_real_completed_wait_injections=True,
        swapchain_usage=0x12, swapchain_transfer_source=False, readback_image_is_separate_fixture_owned_image=True,
        controlled_renderer_not_original_program=True))


def build_gateway_slice(out, c, fixture, gateway_candidate, gateway_verification, gateway_fixture, runtime_import_lib):
    """Reuse the already-verified638 helper/metadata objects, never reassemble them."""
    out.mkdir()
    g = json.loads(Path(gateway_candidate).read_text())
    gv = json.loads(Path(gateway_verification).read_text())
    f = json.loads(Path(gateway_fixture).read_text())
    check(gv['verified'] and gv['complete_COFF_equal'] and gv['candidate'] == S.artifact(gateway_candidate), 'exact frozen638 kernel proof')
    check(f['verified'] and f['complete_COFF_equal'] and f['complete_PE_equal'] and f['kernel_object'] == g['units'][0]['object'], 'exact638 helper pair authority')
    for r in g['inputs']:
        S.checked(r)
    for key in ('object', 'assembly', 'canonical_object', 'canonical_assembly'):
        S.checked(g['units'][0][key])
    S.checked(f['helper_source'])
    S.checked(f['runtime'])
    S.checked(f['controlled_model'])
    check(f['kind_mask'] == 24, 'frozen controlled metadata scope, no production Java callback admission')
    GS = module('frame_638_source', ROOT / 'scripts/client-window-gateway-source.py')
    GN = module('frame_638_readonly_inventory', ROOT / 'tests/client_window_gateway_native.py')
    reader = module('frame_638_complete_COFF', ROOT / 'scripts/jimage-owner-candidate.py')
    model = json.loads(Path(f['controlled_model']['path']).read_text())
    images, rows = [], []
    old_base = Path(gateway_fixture).resolve().parent
    fixture_model = json.loads(Path(fixture['path']).read_text())
    for mode in ('actual', 'canonical'):
        p = out / mode
        p.mkdir()
        old = old_base / mode
        check((old / 'metadata.asm').read_text() == GS.data_assembly(model) and
              (old / 'helpers.asm').read_text() == Path(f['helper_source']['path']).read_text(), 'whole frozen helper/metadata source replay')
        objects = [old / 'metadata.obj', old / 'helpers.obj']
        rows.append([GN.readonly_coff(objects[0]), reader.normalized_coff(objects[1])])
        key = 'object' if mode == 'actual' else 'canonical_object'
        helper_key = 'actual_unit' if mode == 'actual' else 'canonical_unit'
        exports = S.EXPORTS | S.LEGACY_EXPORTS | FIXTURE_EXPORTS | GS.EXPORTS | {GS.POOL, 'boom_client_window_source_sites', 'fixture_heap_cell', 'fixture_rtyp',
                  'fixture_configure_remove', 'fixture_configure_finish'}
        image = p / 'frame-gateway.dll'
        B.execute([B.TOOLS / 'link.exe', '/NOLOGO', '/DLL', '/NOENTRY', '/MACHINE:X64', '/NODEFAULTLIB', '/INCREMENTAL:NO', '/DYNAMICBASE', '/NXCOMPAT',
                   '/BREPRO', '/OUT:' + str(image), *[u[key]['path'] for u in c['units']], g['units'][0][key]['path'],
                   fixture_model[helper_key]['object']['path'], *objects, runtime_import_lib,
                   *[B.SDK / (n + '.lib') for n in ('kernel32', 'user32', 'comctl32')], *['/EXPORT:' + n for n in sorted(exports)]], p / 'linker.log')
        shutil.copyfile(f['runtime']['path'], p / 'boom-runtime.dll')
        check(S.artifact(p / 'boom-runtime.dll')['digest'] == f['runtime']['digest'], 'exact original ASM runtime DLL')
        images.append(S.artifact(image))
    check(rows[0] == rows[1] and Path(images[0]['path']).read_bytes() == Path(images[1]['path']).read_bytes(), 'unchanged638 objects + V2 explicit integration pair')
    return S.save(out / 'verification.json', dict(verified=True, complete_COFF_equal=True, complete_PE_equal=True, actual_image=images[0], canonical_image=images[1],
        gateway_candidate=S.artifact(gateway_candidate), gateway_verification=S.artifact(gateway_verification), gateway_fixture=S.artifact(gateway_fixture),
        runtime=f['runtime'], runtime_import_library=S.artifact(runtime_import_lib), kernel=g['units'][0]['object'], production_object=c['units'][0]['object'],
        reused_helpers=[S.artifact(old_base / 'actual' / (n + '.obj')) for n in ('helpers', 'metadata')],
        old635_Vulkan_object_linked=False, old638_sources_changed=False, callbacks_created_or_invoked=False,
        controlled_metadata_mask_unused=24, production_Java_adapter_installed=False))


def gateway_worker(proof):
    f = json.loads(Path(proof).read_text())
    S.checked(f['actual_image'])
    api = Api(f['actual_image']['path'])
    dll = api.dll
    rt = C.WinDLL(str(Path(f['actual_image']['path']).parent / 'boom-runtime.dll'))
    GS = module('frame_gateway_compat_source', ROOT / 'scripts/client-window-gateway-source.py')
    controls, system, user = C.WinDLL('comctl32.dll'), C.WinDLL('kernel32.dll'), C.WinDLL('user32.dll')
    function(dll, 'fixture_configure_remove', None, P, U)(C.cast(controls.RemoveWindowSubclass, P).value, 0)
    function(dll, 'fixture_configure_finish', None, P, P, P)(C.cast(system.GetCurrentThreadId, P).value, C.cast(system.AcquireSRWLockExclusive, P).value, None)
    owner = (Q * 8192).in_dll(dll, GS.OWNER)
    address = C.addressof(owner)
    pool = C.addressof((C.c_ubyte * 192).in_dll(dll, GS.POOL))
    sites = C.addressof((C.c_ubyte * (len(GS.ARGCOUNTS) * 64)).in_dll(dll, 'boom_client_window_source_sites'))
    class Context(C.Structure):
        _fields_ = [('kind', U), ('pc', U), ('method', U), ('depth', U), ('pending', Q), ('opaque', Q)]
    ctx = Context(0, 7, 9, 3, 0, 0)
    heap = function(rt, 'boom_heap_create', P, Q)(1048576)
    check(heap, 'real ASM heap for controlled638 metadata')
    Q.in_dll(dll, 'fixture_heap_cell').value = heap
    rtyp = C.addressof((C.c_ubyte * 48).in_dll(dll, 'fixture_rtyp'))
    check(function(rt, 'boom_runtime_index_prepare', U, P, P)(rtyp, C.byref(ctx)) == 0, 'controlled RTYP2 source domain prepared')
    init = function(dll, 'boom_client_window_gateway_init', U, P, P)
    call = function(dll, 'boom_client_window_gateway_call', Q, P, P, P, P)
    requests = 0
    def op(code, *args):
        nonlocal requests
        raw = (Q * max(1, len(args)))(*args)
        requests += 1
        return call(C.byref(ctx), raw, sites + sorted(GS.ARGCOUNTS).index(code) * 64, pool)
    check(init(address, pool) == 0, 'unchanged638 owner initialized with V2 factory alias')
    base = Base(api, address + 4096)
    window = op(2, C.addressof(base.config))
    check(window and dword(address, 128) == 0, 'real638 open through explicit V2 signature bridge')
    s = Sidecar(api, base)
    snap = s.acquire()
    child = qword(snap.address, 24)
    hwnd = s.status()['HWND']
    check(hwnd == qword(address, 88) and hwnd == qword(address, 6048), 'same actual HWND in public lower/gateway/unchanged Win32')
    check(function(user, 'GetWindowLongPtrW', Q, P, C.c_int)(hwnd, -21) == address + 6016 and
          function(user, 'IsWindowVisible', C.c_int, P)(hwnd) == 0, 'original USERDATA, hidden owned HWND')
    # Original source operations:3 ready(window),7 poll(window,limit),
    #8 drain(limit),9 geometry(window,out32),14 close(window).
    check(op(3, window) == 1 and dword(address, 128) == 0, '638 ready while base ownership is attached')
    rect = Guarded(32)
    check(op(9, window, rect.address) == 1 and dword(address, 128) == 0, '638 HWND geometry while attached')
    rect.guards()
    check(op(7, window, 256) == 0 and dword(address, 128) == 0, '638 own native queue poll; no Java events/callbacks created')
    check(api.base_call('pump', base.address, 32) == 0, 'explicit legacy pump routes attached Sidecar')
    frame = s.begin(child)
    check(api.base_call('pump', base.address, 32) == 5023, 'recording state is outside the pump idle-state domain; no USER32 dispatch')
    s.abort(child)
    # Existing638 removes its hook first, then the reserved Base refuses close.
    check(api.base_call('close', base.address) == 170, 'V2 base explicitly busy while attached')
    check(op(14, window) == 0 and dword(address, 128) == 31 and s.status()['HWND'] == hwnd and
          function(user, 'IsWindow', C.c_int, P)(hwnd), 'attached lower refuses gateway destruction and preserves HWND/device')
    s.release(child)
    s.close()
    check(op(14, window) == 1 and dword(address, 128) == 0 and not function(user, 'IsWindow', C.c_int, P)(hwnd), 'retry gateway close after detach destroys HWND last')
    check(op(3, window) == 0 and dword(address, 128) == 87, 'old window token not ready after actual close')
    check(op(15) == 1, 'controlled gateway termination')
    check(all(x == 0 for x in (Q * 130).in_dll(dll, GS.ROOTS)), 'unused callback roots zero; no game root span claimed')
    check(function(rt, 'boom_heap_destroy', U, P)(heap) == 1, 'real heap BOOL closed after gateway/window shutdown')
    return dict(requests=requests + api.requests, same_HWND=True, attached_ready_rect_poll=True, close_busy_then_retry=True,
                legacy_pump_explicit_route=True, unchanged638_maps_busy_close_to_status31=True, no_original638_or635_source_changes=True,
                controlled_metadata_mask=24, callbacks_created_or_invoked=False, game_Java_callback_adapter=False)


def worker(candidate, verification, fixture, output, gateway_proof=None):
    c, v = load_inputs(candidate, verification)
    f = checked_fixture(fixture, c)
    if gateway_proof:
        checked_fixture(gateway_proof, c, gateway=True)
    api = Api(f['actual_image']['path'])
    cases, owners = [], []
    started = time.monotonic()
    def run(name, body):
        details = body() or {}
        cases.append(dict(name=name, verified=True, details=details))
        Path(output).with_name('progress.json').write_text(json.dumps(cases, indent=2) + '\n')
    def session():
        base = Base(api).open()
        s = Sidecar(api, base)
        snap = s.acquire()
        owners.append((base, s))
        return base, s, snap, qword(snap.address, 24)
    def finish(base, s, child):
        s.release(child)
        s.close()
        base.close()
    def render(s, snap, child, color=0xFF4000FF):
        frame = s.begin(child)
        resources = (Q * 64)()
        rc = api.record(frame.address, snap.address, C.addressof(resources), color)
        check(rc == 0, 'controlled real swapchain/own-image render passes: ' + repr(rc))
        return frame, resources
    def destroy(resources):
        check(api.destroy(C.addressof(resources)) == 0, 'renderer resources destroyed after completion')
        check(all(qword(C.addressof(resources), at) == 0 for at in (32, 40, 48, 56, 64, 72, 96, 104, 112, 120)), 'all child-owned GPU allocations released')
    def readback(resources, color):
        pixels = Guarded(32)
        check(api.read(C.addressof(resources), pixels.address) == 0, 'completed separate-image coherent readback')
        pixels.guards()
        values = struct.unpack('<8I', pixels.bytes())
        check(values[4:] == (dword(C.addressof(resources), 80), 2, 2, 0) and values[4] in (37, 44), 'raw GPU pixel format and2x2 bounds')
        expected = list(struct.pack('<I', color))
        if values[4] == 44:
            expected = [expected[2], expected[1], expected[0], expected[3]]
        check(all(abs(a - b) <= 1 for value in values[:4] for a, b in zip(struct.pack('<I', value), expected)), 'four actual own-image color-attachment clear pixels')
        return dict(format=values[4], rgba=color, pixels=list(values[:4]), presented_image_readback=False)

    def real_render():
        base, s, snap, child = session()
        st = s.status()
        check(st['children'] == 1 and st['flags'] == 4 and st['session'] != 0 and st['HWND'] != 0, 'actual attached/public device/window state')
        check(api.base_call('close', base.address) == api.base_call('present', base.address, 0) == 170, 'attachment excludes legacy GPU mutation/destruction')
        check(api.call('close', s.address) == 170, 'live child excludes detach')
        frame, resources = render(s, snap, child)
        check(api.call('close', s.address) == api.call('child_release', s.address, child) == 170, 'live frame excludes detach/child release')
        check(api.call('end', s.address, qword(frame.address, 24) ^ 0x10000) == 87 and s.status()['phase'] == 3, 'wrong frame generation cannot submit')
        # End only accepts canonical native token/state; altered copied output
        # cannot redirect the command/image/device pointers.
        copied = bytearray(frame.bytes())
        copied[40:56] = b'\xFF' * 16
        C.memmove(frame.address, bytes(copied), 128)
        s.end(frame)
        details = readback(resources, 0xFF4000FF)
        destroy(resources)
        st = s.status()
        check(st['completed'] == 1 and st['aborted'] == 0 and st['phase'] == 0 and st['acquire'] == st['render'] == 0, 'real submit and maintenance present-resource fence completed')
        check(api.call('end', s.address, qword(frame.address, 24)) == 87, 'completed frame token cannot be replayed')
        finish(base, s, child)
        return dict(details, actual_swapchain_renderpass_clear_present=True, separate_readback_image=True)
    run('public_capability_real_render_pass_present_and_separate_readback', real_render)

    def guards():
        base, s, snap, child = session()
        saved = C.string_at(s.address, 2048)
        check(api.call('child_acquire', s.address, s.address + 256, 768) == 87 and s.status()['children'] == 1, 'whole owner output alias rejected before publication')
        bad = Guarded(128)
        old = bad.bytes()
        check(api.call('begin', s.address, child, bad.address, 120) == 87 and bad.bytes() == old, 'wrong frame output ABI cannot acquire an image')
        result = []
        def foreign():
            other = Guarded(128)
            before = other.bytes()
            rc = api.call('status', s.address, other.address, 128)
            result.append((rc, before == other.bytes()))
        thread = threading.Thread(target=foreign)
        thread.start()
        thread.join(5)
        check(not thread.is_alive() and result == [(1444, True)], 'same OS-thread public contract; foreign output unchanged')
        copied = (Q * 256).from_buffer_copy(C.string_at(s.address, 2048))
        check(api.call('status', copied, bad.address, 128) == 13, 'fixed owner address cannot be copied')
        finish(base, s, child)
        return dict(foreign_OS_thread=True, failed_outputs_unchanged=True)
    run('public_output_alias_size_thread_and_fixed_address_guards', guards)

    def children():
        base, s, first, child = session()
        snapshots = [first] + [s.acquire() for _ in range(15)]
        check(s.status()['children'] == 16, 'bounded actual sixteen-child ownership')
        extra = Guarded(768)
        old = extra.bytes()
        check(api.call('child_acquire', s.address, extra.address, 768) == 170 and extra.bytes() == old, 'full child table refuses without overwriting output')
        for snap in snapshots:
            s.release(qword(snap.address, 24))
        check(api.call('child_release', s.address, child) == 87, 'released child token cannot be reused')
        fresh = s.acquire()
        check(qword(fresh.address, 24) != child, 'recycled slot has fresh generation')
        finish(base, s, qword(fresh.address, 24))
    run('sixteen_children_generation_and_close_ownership', children)

    def pump_reentry():
        base, s, snap, child = session()
        user, controls = C.WinDLL('user32.dll'), C.WinDLL('comctl32.dll')
        hwnd = s.status()['HWND']
        callback = C.cast(api.dll.fixture_vf_subclass, P).value
        function(api.dll, 'fixture_vf_reentry_configure', None, P)(s.address)
        set_sub = function(controls, 'SetWindowSubclass', C.c_int, P, P, Q, Q)
        remove = function(controls, 'RemoveWindowSubclass', C.c_int, P, P, Q)
        check(set_sub(hwnd, callback, 644, 0), 'own hidden HWND native observation subclass')
        try:
            check(function(user, 'PostMessageW', C.c_int, P, U, Q, Q)(hwnd, 0x8054, 0, 0), 'own bounded message queued')
            check(api.base_call('pump', base.address, 256) == 0, 'legacy public pump follows explicit attached lower')
            results = [U.in_dll(api.dll, 'fixture_vf_reentry_' + n).value for n in ('calls', 'status', 'pump', 'child', 'flags')]
            check(results[:4] == [1, 0, 170, 170] and results[4] & 2, 'real USER32 callback reads status and rejects recursive mutators without GPU-lock deadlock: ' + repr(results))
        finally:
            check(remove(hwnd, callback, 644), 'observation hook removed before HWND close')
            function(api.dll, 'fixture_vf_reentry_configure', None, P)(None)
        frame = s.begin(child)
        check(api.base_call('pump', base.address, 1) == 5023, 'recording lease excludes the idle-only USER32 dispatch operation')
        s.abort(child)
        finish(base, s, child)
    run('actual_USER32_reentry_readonly_status_no_GPU_guard_deadlock', pump_reentry)

    def cancel_recording():
        base, s, snap, child = session()
        frame = s.begin(child)
        before = s.status()
        s.abort(child)
        st = s.status()
        check(st['outcome'] == 1 and st['aborted'] == before['aborted'] + 1 and st['completed'] == before['completed'] and
              st['phase'] == 0 and st['acquire'] == st['render'] == 0, 'acquire semaphore consumed before real release, no fake present')
        frame = s.begin(child)
        s.abort(child)
        finish(base, s, child)
    run('unsubmitted_abort_consumes_acquire_signal_and_releases_actual_image', cancel_recording)

    def acquire_timeout():
        base, s, snap, child = session()
        api.fault(1, 1)
        s.begin(child, 1460)
        st = s.status()
        check(api.injected() == 1 and st['phase'] == st['acquire'] == st['render'] == 0 and st['frame'] == 0, 'not-acquired timeout creates no signal/image obligation')
        frame = s.begin(child)
        s.abort(child)
        finish(base, s, child)
    run('not_acquired_timeout_output_unchanged_and_real_retry', acquire_timeout)

    def submit_or_end_oom():
        details = []
        for mode, phase in ((3, 11), (8, 12)):
            base, s, snap, child = session()
            frame, resources = render(s, snap, child)
            api.fault(mode, 1)
            s.end(frame, 31)
            check(api.injected() == 1 and s.status()['phase'] == phase, 'not-enqueued submit/end failure retains exact abort/retry phase')
            s.abort(child)
            check(s.status()['outcome'] == 1 and s.status()['completed'] == 0, 'failed/unsubmitted recording never presented')
            destroy(resources)
            frame = s.begin(child)
            s.abort(child)
            finish(base, s, child)
            details.append(dict(mode=mode, phase=phase))
        return dict(controlled_failures=details)
    run('not_enqueued_submit_and_end_command_failure_abort_no_double_end', submit_or_end_oom)

    def present_oom():
        base, s, snap, child = session()
        frame, resources = render(s, snap, child)
        api.fault(4, 1)
        s.end(frame, 31)
        st = s.status()
        check(api.injected() == 1 and st['phase'] == 5 and st['render'] == 2 and st['completed'] == 0, 'OOM was not enqueued; render signal remains, no unsignaled present-fence pending')
        s.abort(child)
        check(s.status()['outcome'] == 1 and s.status()['aborted'] == 1 and s.status()['completed'] == 0, 'actual render signal drained before release; no fake frame')
        destroy(resources)
        frame, resources = render(s, snap, child)
        s.end(frame)
        destroy(resources)
        finish(base, s, child)
    run('present_OOM_not_enqueued_drain_render_signal_then_release_and_retry', present_oom)

    def wait_timeouts():
        details = []
        for nth in (1, 2):
            base, s, snap, child = session()
            frame, resources = render(s, snap, child)
            api.fault(5, nth)
            s.end(frame, 1460)
            check(api.injected() == 1 and s.status()['phase'] == (4 if nth == 1 else 6), 'timeout retains submit versus present obligation')
            if nth == 1:
                s.end(frame)
                check(s.status()['completed'] == 1 and s.status()['aborted'] == 0, 'end resumes existing submit, never resubmits')
            else:
                s.abort(child)
                check(s.status()['outcome'] == 2 and s.status()['completed'] == 1 and s.status()['aborted'] == 0, 'already-enqueued present completes; abort does not release/relabel it')
            destroy(resources)
            finish(base, s, child)
            details.append(dict(real_completed_wait_injection=nth))
        return dict(controlled_timeouts=details)
    run('submit_and_present_wait_timeouts_resume_distinct_real_obligations', wait_timeouts)

    def release_retry():
        base, s, snap, child = session()
        frame = s.begin(child)
        api.fault(7, 1)
        s.abort(child, 31)
        check(api.injected() == 1 and s.status()['phase'] == 9 and s.status()['aborted'] == 0, 'release OOM retains acquired image after completed drain')
        s.abort(child)
        check(s.status()['outcome'] == 1 and s.status()['aborted'] == 1, 'release retried without duplicate binary wait')
        finish(base, s, child)
    run('release_failure_retains_image_and_exact_drain_retry', release_retry)

    def out_of_date():
        base, s, snap, child = session()
        api.fault(2, 1)
        s.begin(child, 31)
        st = s.status()
        check(api.injected() == 1 and st['needs_close'] == 1 and st['phase'] == 10 and st['frame'] == 0 and not st['flags'] & 4,
              'not-acquired out-of-date retires session without publishing a frame')
        old_session, old_generation = st['session'], st['base_generation']
        finish(base, s, child)
        base.open()
        check(api.call('attach', s.address) == 0, 'same Sidecar actual device reopen')
        fresh = s.acquire()
        check(s.status()['session'] > old_session and s.status()['base_generation'] > old_generation, 'both session and actual device generation advance')
        s.begin(child, 87)
        frame = s.begin(qword(fresh.address, 24))
        s.abort(qword(fresh.address, 24))
        finish(base, s, qword(fresh.address, 24))
    run('retired_WSI_actual_close_reopen_invalidates_old_capabilities', out_of_date)

    def lost_reopen():
        base, s, snap, child = session()
        frame, resources = render(s, snap, child)
        api.fault(6, 1)
        s.end(frame, 31)
        st = s.status()
        check(api.injected() == 1 and st['lost'] == 1 and st['needs_close'] == 1 and not st['flags'] & 4, 'controlled lost after actual successful submit wait, never successful frame/readback')
        s.abort(child)
        check(s.status()['outcome'] == 4 and s.status()['completed'] == 0, 'lost retirement, not a present or released-abort claim')
        # The delegate already completed the real fence before returning lost;
        # this is why test resources can be destroyed without a physical loss.
        destroy(resources)
        first, generation, session_id = st['first'], st['base_generation'], st['session']
        finish(base, s, child)
        base.open()
        check(api.call('attach', s.address) == 0, 'same Sidecar reattaches to real reopened device')
        st = s.status()
        check(st['lost'] == 0 and st['flags'] == 4 and st['first'] == first and st['base_generation'] > generation and
              st['session'] > session_id, 'F1: current device loss synchronized on successful attach, lifetime first failure retained')
        fresh = s.acquire()
        s.begin(child, 87)
        frame, resources = render(s, fresh, qword(fresh.address, 24))
        s.end(frame)
        readback(resources, 0xFF4000FF)
        destroy(resources)
        finish(base, s, qword(fresh.address, 24))
        return dict(physical_device_loss=False, real_GPU_submit_completed_before_injection=True, real_device_close_open=True,
                    same_fixed_Sidecar=True, old_tokens_rejected=True, F1_current_loss_not_stale=True)
    run('controlled_lost_actual_device_reopen_same_Sidecar_new_generation_F1', lost_reopen)

    gateway = None
    if gateway_proof:
        gateway = gateway_worker(gateway_proof)
        run('explicit_frozen638_same_HWND_V2_attachment_poll_and_close_slice', lambda: gateway)
    check(all(dword(base.address, 12) == 4 and s.status()['state'] == 4 for base, s in owners), 'every native owner closed, no live GPU/window/child/lease')
    S.save(output, dict(verified=True, production_candidate=S.artifact(candidate), production_verification=S.artifact(verification),
        production_object=c['units'][0]['object'], fixture_verification=S.artifact(fixture), gateway_fixture_verification=S.artifact(gateway_proof) if gateway_proof else None,
        cases=cases, case_count=len(cases), requests=api.requests + (gateway['requests'] if gateway else 0), all_owners_closed=True,
        actual_hardware_GPU=True, actual_swapchain_render_pass_clear_present=True, separate_fixture_owned_image_clear_readback=True,
        presented_image_pixels_read_back=False, queue_idle_is_not_present_completion=True, all_private_owner_dispatch_writes=False,
        controlled_faults_are_not_physical_device_loss=True, old635_638_sources_unchanged=True, explicit638_integration_tested=bool(gateway),
        NoShowWindow_or_desktop_input_or_accounts=True, original_shader_pipeline=False, original_Java_draw=False, full_game_ready=False,
        elapsed_seconds=time.monotonic() - started))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('candidate', 'verification', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--validate-inputs-only', action='store_true')
    parser.add_argument('--worker', action='store_true')
    parser.add_argument('--fixture', type=Path)
    parser.add_argument('--gateway-proof', type=Path)
    parser.add_argument('--reuse-fixture', type=Path, help='Exact verified controlled fixture pair; reuses its objects without ML64')
    for name in ('gateway-candidate', 'gateway-verification', 'gateway-fixture', 'runtime-import-lib'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    c, v = load_inputs(args.candidate, args.verification)
    if args.validate_inputs_only:
        if args.fixture:
            checked_fixture(args.fixture, c)
        if args.gateway_proof:
            checked_fixture(args.gateway_proof, c, gateway=True)
        print(json.dumps(dict(verified=True, candidate=S.artifact(args.candidate), verification=S.artifact(args.verification),
                             fixture=S.artifact(args.fixture) if args.fixture else None, gateway=S.artifact(args.gateway_proof) if args.gateway_proof else None)))
        return
    if args.worker:
        worker(args.candidate, args.verification, args.fixture, args.output, args.gateway_proof)
        return
    out = args.output.resolve()
    check(any(out.is_relative_to(ROOT / name) for name in ('.boom', 'dist')) and not out.exists(), 'fresh ignored project output')
    out.mkdir(parents=True)
    before = [S.artifact(p) for p in (__file__, ROOT / 'tests/fixtures/vulkan_frame_owner.asm', args.candidate, args.verification)] + c['inputs']
    gateway_args = [args.gateway_candidate, args.gateway_verification, args.gateway_fixture, args.runtime_import_lib]
    check(all(x is None for x in gateway_args) or all(x is not None for x in gateway_args), 'complete explicit638 input set required')
    if all(gateway_args):
        before += [S.artifact(p) for p in gateway_args]
    try:
        if args.reuse_fixture:
            checked_fixture(args.reuse_fixture, c)
            before.append(S.artifact(args.reuse_fixture))
            fixture = S.artifact(args.reuse_fixture)
        else:
            fixture = build_fixture(out / 'fixture', c)
        gateway = build_gateway_slice(out / 'gateway-fixture', c, fixture, *gateway_args) if all(gateway_args) else None
        command = [sys.executable, str(Path(__file__).resolve()), '--candidate', str(args.candidate.resolve()), '--verification', str(args.verification.resolve()),
                   '--output', str(out / 'verification.json'), '--worker', '--fixture', fixture['path']]
        if gateway:
            command += ['--gateway-proof', gateway['path']]
        S.save(out / 'native-command.json', command)
        with (out / 'native.log').open('xb') as log:
            run = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=90, creationflags=subprocess.CREATE_NO_WINDOW)
        check(run.returncode == 0, 'owned native worker failed: ' + str(out / 'native.log'))
        check(before == [S.artifact(r['path']) for r in before], 'all native source/production inputs unchanged')
        result = json.loads((out / 'verification.json').read_text())
        check(result['verified'] and result['all_owners_closed'], 'all native resources closed')
        S.save(out / 'inputs-before-after.json', dict(verified=True, inputs=before, all_equal=True, native=S.artifact(out / 'verification.json')))
        print(json.dumps(dict(verification=S.artifact(out / 'verification.json'), case_count=result['case_count'], requests=result['requests'])))
    except BaseException as error:
        S.save(out / 'first-failure.json', dict(error=repr(error), traceback=traceback.format_exc()))
        raise


if __name__ == '__main__':
    main()
