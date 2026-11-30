"""Own hidden HWNDs only: ASM owner lifecycle, queue isolation and WinAPI failure rollback."""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import traceback
from uuid import uuid4

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
P, U, Q = C.c_void_p, C.c_uint32, C.c_uint64


def check(value, message):
    if not value:
        raise AssertionError(message)


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


S = module('win32_window_owner_source', ROOT / 'scripts/win32-window-owner-source.py')


def function(dll, name, result, *arguments):
    call = getattr(dll, name)
    call.restype, call.argtypes = result, arguments
    return call


class Config(C.Structure):
    _fields_ = [('magic', U), ('abi', U), ('bytes', U), ('reserved', U),
                ('name', P), ('name_units', U), ('width', U),
                ('title', P), ('title_units', U), ('height', U), ('reserved48', Q), ('reserved56', Q)]


class Msg(C.Structure):
    _fields_ = [('hwnd', P), ('message', U), ('wparam', Q), ('lparam', C.c_int64),
                ('time', U), ('x', C.c_int32), ('y', C.c_int32), ('private', U)]


class Owner:
    def __init__(self, api, name=None):
        self.api = api
        self.storage = (Q * 24)()
        self.address = C.addressof(self.storage)
        self.name = C.create_unicode_buffer(name or ('Boom_Asm_Hidden_' + uuid4().hex))
        self.title = C.create_unicode_buffer('ASM owned hidden fixture')
        self.config = Config(0x46435757, 1, 64, 0, C.addressof(self.name), len(self.name.value), 64,
                             C.addressof(self.title), len(self.title.value), 48, 0, 0)
        check(api.call('init', self.address) == 0, 'zero native Owner192 init')

    def d(self, offset):
        return U.from_address(self.address + offset).value

    def q(self, offset):
        return Q.from_address(self.address + offset).value

    def snapshot(self):
        return C.string_at(self.address, 192)

    def open(self):
        check(self.api.call('open', self.address, C.byref(self.config)) == 0, 'real hidden CreateWindowExW')
        return self

    def close(self):
        check(self.api.call('close', self.address) == 0, 'same-thread real destroy/unregister')
        check(self.d(12) == 4 and self.q(32) == self.q(40) == self.d(24) == self.d(20) == self.d(136) == 0,
              'no owned HWND/class/module/busy/callback left')


class Api:
    def __init__(self, image):
        self.dll = C.WinDLL(str(image))
        self.functions = dict(init=function(self.dll, 'boom_win32_window_owner_init', U, P),
            open=function(self.dll, 'boom_win32_window_owner_open', U, P, P),
            pump=function(self.dll, 'boom_win32_window_owner_pump', U, P, U),
            post=function(self.dll, 'boom_win32_window_owner_post', U, P, Q, Q),
            close=function(self.dll, 'boom_win32_window_owner_close', U, P))
        self.requests = 0

    def call(self, name, *arguments):
        self.requests += 1
        return self.functions[name](*arguments)


def native_cases(image, creation_failure, close_failure):
    user, kernel = C.WinDLL('user32'), C.WinDLL('kernel32')
    is_window = function(user, 'IsWindow', C.c_int, P)
    visible = function(user, 'IsWindowVisible', C.c_int, P)
    get_long = function(user, 'GetWindowLongPtrW', Q, P, C.c_int)
    send = function(user, 'SendMessageW', Q, P, U, Q, Q)
    peek = function(user, 'PeekMessageW', C.c_int, P, P, U, U, U)
    get_class = function(user, 'GetClassInfoExW', C.c_int, P, C.c_wchar_p, P)
    post_quit = function(user, 'PostQuitMessage', None, C.c_int)
    post_thread = function(user, 'PostThreadMessageW', C.c_int, U, U, Q, Q)
    osid = function(kernel, 'GetCurrentThreadId', U)
    get_thread = function(user, 'GetWindowThreadProcessId', U, P, P)
    api = Api(image)
    failed_create = Api(creation_failure)
    failed_close = Api(close_failure)
    configure_failure = function(failed_close.dll, 'fixture_window_fail_once', None, U, P, P)
    real_destroy = C.cast(getattr(user, 'DestroyWindow'), P).value
    real_unregister = C.cast(getattr(user, 'UnregisterClassW'), P).value
    results = []

    def registered(owner):
        storage = (Q * 10)()
        U.from_buffer(storage).value = 80
        return bool(get_class(owner.api.dll._handle, owner.name.value, C.byref(storage)))

    def case(name, body):
        start = sum(a.requests for a in (api, failed_create, failed_close))
        extra = body() or {}
        row = dict(case=name, verified=True,
                   requests=sum(a.requests for a in (api, failed_create, failed_close)) - start, **extra)
        results.append(row)
        print(json.dumps(row), flush=True)

    def lifecycle():
        owner = Owner(api).open()
        hwnd = owner.q(32)
        try:
            check(is_window(hwnd) and not visible(hwnd), 'only initially hidden real own HWND')
            check(get_long(hwnd, -21) == owner.address, 'own WNDPROC installed native userdata')
            check(get_long(hwnd, -16) & 0x10000000 == 0, 'WS_VISIBLE absent')
            check(get_thread(hwnd, None) == owner.d(16) == osid(), 'OS HWND owner is native owner OSID')
            check(owner.d(12) == 2 and owner.q(64) == 1 and owner.d(136) == 0, 'WM_NCCREATE synchronized before return')
            check(registered(owner), 'class really registered in provider module')
        finally:
            owner.close()
        check(not is_window(hwnd) and not registered(owner), 'real HWND and class both retired')
        check(owner.q(72) == owner.q(80) == 1, 'one NCDESTROY and one successful DestroyWindow')
        return dict(real_hidden_HWND=True, visible=False, destroy_count=1)
    case('real_hidden_creation_WNDPROC_identity_and_destruction', lifecycle)

    def queue_isolation():
        one, two = Owner(api).open(), Owner(api).open()
        try:
            for value in range(3):
                check(api.call('post', one.address, 0x100000000 + value, 0xFEDCBA9876543210) == 0, 'post own scalar message')
            check(api.call('post', two.address, 9, 10) == 0, 'second own window queue')
            for _ in range(8):
                check(api.call('pump', one.address, 2) == 0 and one.d(124) <= 2, 'bounded own pump')
                if one.q(96) == 3:
                    break
            check(one.q(96) == 3 and one.q(104) == 0x100000002 and one.q(112) == 0xFEDCBA9876543210,
                  'full 64-bit message data reaches actual ASM WNDPROC')
            check(two.q(96) == 0, 'other HWND posted message not dispatched')
            check(api.call('pump', two.address, 16) == 0 and two.q(96) == 1, 'other owner retains its own queue')
        finally:
            two.close()
            one.close()
    case('bounded_message_pump_preserves_other_owner_queue', queue_isolation)

    def close_request():
        owner = Owner(api).open()
        hwnd = owner.q(32)
        try:
            check(send(hwnd, 0x10, 0, 0) == 0 and owner.d(56) == 1 and is_window(hwnd),
                  'own WM_CLOSE is a request, explicit owner close destroys')
        finally:
            owner.close()
        msg = Msg()
        check(not peek(C.byref(msg), P(-1), 0x12, 0x12, 0), 'close does not post process/thread quit')
    case('WM_CLOSE_request_does_not_destroy_or_post_thread_quit', close_request)

    def repeat_closed():
        owner = Owner(api).open()
        owner.close()
        before = owner.snapshot()
        for _ in range(3):
            check(api.call('close', owner.address) == 0 and owner.snapshot() == before, 'closed repeat is byte-idempotent')
        check(api.call('open', owner.address, C.byref(owner.config)) == 5023 and owner.snapshot() == before,
              'no implicit owner identity reuse')
        check(api.call('post', owner.address, 1, 2) == 5023 and owner.snapshot() == before, 'closed post rejected')
        empty = Owner(api)
        empty.close()
    case('closed_idempotence_and_unopened_close', repeat_closed)

    def input_guards():
        owner = Owner(api)
        before = owner.snapshot()
        check(api.call('init', owner.address) == 87 and owner.snapshot() == before, 'initialized native storage not reinitialized')
        check(api.call('init', None) == 87 and api.call('close', None) == 87, 'null native pointers rejected')
        check(api.call('close', owner.address + 1) == 87 and owner.snapshot() == before, 'unaligned native pointer rejected')
        original = bytes(owner.config)
        corruptions = [(0, 0), (4, 2), (8, 63), (12, 1), (24, 0), (24, 256), (28, 0), (44, 4097), (48, 1)]
        for offset, value in corruptions:
            C.memmove(C.byref(owner.config), original, 64)
            U.from_address(C.addressof(owner.config) + offset).value = value
            check(api.call('open', owner.address, C.byref(owner.config)) == 87 and owner.snapshot() == before,
                  'invalid Config64 leaves owner byte-exact')
        C.memmove(C.byref(owner.config), original, 64)
        old_name = owner.config.name
        owner.config.name = owner.address
        check(api.call('open', owner.address, C.byref(owner.config)) == 87 and owner.snapshot() == before,
              'UTF16 alias to mutable owner refused before read')
        owner.config.name = old_name
        check(api.call('open', owner.address, owner.address) == 87 and owner.snapshot() == before, 'config owner alias rejected')
        owner.close()
        return dict(config_rejections=len(corruptions) + 2)
    case('native_header_config_range_and_alias_guards', input_guards)

    def thread_rejection():
        owner = Owner(api).open()
        before, errors = owner.snapshot(), []
        def wrong_thread():
            try:
                check(osid() != owner.d(16), 'actual other OS thread')
                statuses = [api.call('open', owner.address, C.byref(owner.config)),
                            api.call('pump', owner.address, 1), api.call('post', owner.address, 1, 2), api.call('close', owner.address)]
                check(statuses == [1444] * 4 and owner.snapshot() == before, 'wrong thread never mutates or calls resource API')
            except BaseException as error:
                errors.append(repr(error))
        thread = threading.Thread(target=wrong_thread)
        thread.start()
        thread.join(5)
        check(not thread.is_alive() and not errors, 'wrong-thread worker terminal: ' + repr(errors))
        owner.close()
    case('foreign_OS_thread_refused_without_partial_mutation', thread_rejection)

    def busy_rejection():
        owner = Owner(api).open()
        try:
            for offset in (20, 136):
                U.from_address(owner.address + offset).value = 1  # explicit native-header boundary fixture
                before = owner.snapshot()
                statuses = [api.call('open', owner.address, C.byref(owner.config)), api.call('pump', owner.address, 1),
                            api.call('post', owner.address, 1, 2), api.call('close', owner.address)]
                check(statuses == [170] * 4 and owner.snapshot() == before, 'active API or callback cannot reenter lifecycle')
                U.from_address(owner.address + offset).value = 0
        finally:
            owner.close()
    case('native_API_and_callback_busy_guards', busy_rejection)

    def class_collision():
        name = 'Boom_Asm_Collision_' + uuid4().hex
        one, two = Owner(api, name).open(), Owner(api, name)
        try:
            check(api.call('open', two.address, C.byref(two.config)) == 1410, 'existing class is not silently adopted')
            check(two.d(12) == 4 and two.q(32) == two.q(40) == two.d(24) == 0, 'failed second registration owns no class/handle')
            check(is_window(one.q(32)) and registered(one), 'failed second owner cannot unregister first owner class')
        finally:
            two.close()
            one.close()
    case('duplicate_class_registration_preserves_original_owner', class_collision)

    def create_rollback():
        owner = Owner(failed_create)
        check(failed_create.call('open', owner.address, C.byref(owner.config)) == 1234, 'controlled CreateWindowExW failure')
        check(owner.d(48) == 1234 and owner.d(52) == 0 and owner.d(12) == 4 and owner.d(24) == owner.q(32) == owner.q(40) == 0,
              'real successful registration was rolled back after create failure')
        check(not registered(owner), 'actual OS class no longer registered')
        owner.close()
        return dict(controlled_WinAPI_failure=True, production_object_unchanged=True, real_registration_and_unregistration=True)
    case('create_failure_rolls_back_real_class_registration', create_rollback)

    def close_retry(mode):
        owner = Owner(failed_close).open()
        hwnd = owner.q(32)
        configure_failure(mode, real_destroy, real_unregister)
        check(failed_close.call('close', owner.address) == 1234 and owner.d(12) == 5 and owner.d(52) == 1234,
              'cleanup failure reports retained resources')
        if mode == 1:
            check(owner.q(32) == hwnd and is_window(hwnd) and registered(owner) and owner.q(80) == 0,
                  'failed DestroyWindow retains actual HWND/class')
        else:
            check(owner.q(32) == 0 and not is_window(hwnd) and registered(owner) and owner.q(80) == 1,
                  'failed unregister retains only class; actual HWND already destroyed')
        owner.close()
        check(owner.q(80) == owner.q(72) == 1 and not is_window(hwnd) and not registered(owner),
              'retry releases resources exactly once through real WinAPI')
        return dict(controlled_WinAPI_failure=True, production_object_unchanged=True)
    case('DestroyWindow_failure_retains_handle_and_retry_closes', lambda: close_retry(1))
    case('UnregisterClass_failure_retains_class_and_retry_closes', lambda: close_retry(2))

    def quit_isolation():
        owner = Owner(api).open()
        msg = Msg()
        try:
            check(post_thread(osid(), 0x8007, 0x1234, 0x5678), 'own native thread control message')
            check(api.call('pump', owner.address, 16) == 0, 'own HWND pump')
            check(peek(C.byref(msg), P(-1), 0x8007, 0x8007, 1) and msg.message == 0x8007 and msg.wparam == 0x1234,
                  'unrelated thread message remains queued')
            post_quit(73)
            check(api.call('pump', owner.address, 16) == 0 and owner.d(60) == 1, 'pump observes native WM_QUIT')
            check(peek(C.byref(msg), P(-1), 0x12, 0x12, 1) and msg.message == 0x12 and msg.wparam == 73,
                  'WM_QUIT remains available with exact original exit code')
        finally:
            owner.close()
    case('thread_messages_and_WM_QUIT_are_preserved', quit_isolation)

    def parallel_owners():
        barrier, errors, ids = threading.Barrier(4), [], []
        def run(index):
            owner = None
            try:
                owner = Owner(api).open()
                ids.append((osid(), owner.q(32)))
                check(get_thread(owner.q(32), None) == osid() and not visible(owner.q(32)), 'thread-local hidden HWND')
                barrier.wait(timeout=5)
                for value in range(8):
                    check(api.call('post', owner.address, index * 16 + value, value) == 0, 'parallel own post')
                for _ in range(8):
                    check(api.call('pump', owner.address, 16) == 0, 'parallel own pump')
                    if owner.q(96) == 8:
                        break
                check(owner.q(96) == 8 and owner.q(104) == index * 16 + 7, 'independent owner native message state')
            except BaseException as error:
                errors.append(repr(error))
            finally:
                if owner:
                    try:
                        owner.close()
                    except BaseException as error:
                        errors.append(repr(error))
        threads = [threading.Thread(target=run, args=(index,)) for index in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        check(all(not thread.is_alive() for thread in threads) and not errors, 'all owner OS threads closed: ' + repr(errors))
        check(len({row[0] for row in ids}) == len({row[1] for row in ids}) == 4, 'four independent live threads/HWNDs')
        return dict(OS_threads=4, hidden_HWNDs=4, posts=32)
    case('four_OS_threads_own_independent_hidden_windows', parallel_owners)
    return results, sum(a.requests for a in (api, failed_create, failed_close))


CREATE_FAILURE = '''option casemap:none
EXTERN SetLastError:PROC
PUBLIC CreateWindowExW
.code
CreateWindowExW PROC FRAME
    sub rsp,40
    .allocstack 40
    .endprolog
    mov ecx,1234
    call SetLastError
    xor eax,eax
    add rsp,40
    ret
CreateWindowExW ENDP
END
'''

CLOSE_FAILURE = '''option casemap:none
EXTERN SetLastError:PROC
PUBLIC fixture_window_fail_once
PUBLIC DestroyWindow
PUBLIC UnregisterClassW
.data
fixture_failure_mode DWORD 0
ALIGN 8
fixture_real_destroy QWORD 0
fixture_real_unregister QWORD 0
.code
fixture_window_fail_once PROC
    mov DWORD PTR [fixture_failure_mode],ecx
    mov QWORD PTR [fixture_real_destroy],rdx
    mov QWORD PTR [fixture_real_unregister],r8
    ret
fixture_window_fail_once ENDP
DestroyWindow PROC FRAME
    sub rsp,40
    .allocstack 40
    .endprolog
    cmp DWORD PTR [fixture_failure_mode],1
    je fixture_destroy_fail
    mov rax,QWORD PTR [fixture_real_destroy]
    add rsp,40
    jmp rax
fixture_destroy_fail:
    mov DWORD PTR [fixture_failure_mode],0
    mov ecx,1234
    call SetLastError
    xor eax,eax
    add rsp,40
    ret
DestroyWindow ENDP
UnregisterClassW PROC FRAME
    sub rsp,40
    .allocstack 40
    .endprolog
    cmp DWORD PTR [fixture_failure_mode],2
    je fixture_unregister_fail
    mov rax,QWORD PTR [fixture_real_unregister]
    add rsp,40
    jmp rax
fixture_unregister_fail:
    mov DWORD PTR [fixture_failure_mode],0
    mov ecx,1234
    call SetLastError
    xor eax,eax
    add rsp,40
    ret
UnregisterClassW ENDP
END
'''


def build_fixture(output, args, production):
    reader = S.module('window_fixture_COFF', ROOT / 'scripts/jimage-owner-candidate.py')
    results = {}
    for name, text in (('create-failure', CREATE_FAILURE), ('close-failure', CLOSE_FAILURE)):
        units, images, normalized = [], [], []
        for label in ('actual', 'canonical'):
            directory = output / name / label
            directory.mkdir(parents=True)
            asm, obj, dll = (directory / item for item in ('fixture.asm', 'fixture.obj', name + '.dll'))
            S.save(asm, text)
            S.execute([args.ml64, '/nologo', '/c', '/Fo' + str(obj), asm], directory / 'assembler.log')
            command = [args.link, '/NOLOGO', '/DLL', '/NOENTRY', '/MACHINE:X64', '/NODEFAULTLIB', '/INCREMENTAL:NO',
                       '/DYNAMICBASE', '/NXCOMPAT', '/BREPRO', '/OUT:' + str(dll), production, obj,
                       args.sdk_lib / 'kernel32.lib', args.sdk_lib / 'user32.lib']
            command += ['/EXPORT:' + item for item in sorted(S.EXPORTS)]
            if name == 'close-failure':
                command += ['/EXPORT:fixture_window_fail_once']
            S.execute(command, directory / 'linker.log')
            units.append(dict(assembly=S.artifact(asm), object=S.artifact(obj)))
            images.append(S.artifact(dll))
            normalized.append(reader.normalized_coff(obj))
        check(normalized[0] == normalized[1] and Path(images[0]['path']).read_bytes() == Path(images[1]['path']).read_bytes(),
              'actual/canonical controlled-failure fixture COFF and whole PE')
        results[name] = dict(image=images[0], units=units, production_object=S.artifact(production),
                             complete_COFF_equal=True, complete_PE_byte_equal=True, controlled_WinAPI_failure=True)
    return results


def run(args):
    out = args.output.resolve()
    check(any(out.is_relative_to(ROOT / name) for name in ('.boom', 'dist')) and not out.exists(), 'fresh ignored test output required')
    out.mkdir(parents=True)
    start = time.monotonic()
    inputs = [S.artifact(path) for path in (Path(__file__), ROOT / 'scripts/win32-window-owner-source.py', args.candidate,
                                         args.ml64, args.link, args.sdk_lib / 'kernel32.lib', args.sdk_lib / 'user32.lib')]
    try:
        candidate = json.loads(args.candidate.read_bytes())
        check(candidate['schema'] == 'asm_win32_hidden_window_owner_candidate_v1' and candidate['abi'] == S.ABI,
              'explicit production owner candidate')
        for row in candidate['inputs']:
            S.checked(row)
        production = S.checked(candidate['actual']['object'])
        image = S.checked(candidate['image'])
        check(S.checked(candidate['actual']['assembly']).read_text(encoding='utf-8') == S.assembly(), 'production whole ASM replay')
        verification = json.loads((args.candidate.parent / 'verification.json').read_bytes())
        check(verification['verified'] and verification['candidate'] == S.artifact(args.candidate) and
              verification['complete_COFF_equal'] and verification['complete_PE_byte_equal'], 'paired production required')
        fixtures = build_fixture(out / 'fixtures', args, production)
        manifest = S.save(out / 'native-inputs.json', dict(production_image=S.artifact(image), production_object=S.artifact(production),
                         candidate=S.artifact(args.candidate), machine_verification=S.artifact(args.candidate.parent / 'verification.json'), fixtures=fixtures))
        command = [sys.executable, str(Path(__file__).resolve()), '--native-worker', '--output', str(out)]
        S.save(out / 'native-command.json', dict(command=command, owned_timeout_seconds=45, initially_hidden_only=True))
        with (out / 'native-stdout.log').open('xb') as log:
            process = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
        check(process.returncode == 0, 'bounded native worker: ' + str(out / 'native-stdout.log'))
        native = json.loads((out / 'native-verification.json').read_bytes())
        check(native['verified'], 'actual hidden-window native results')
        check(all(S.artifact(row['path']) == row for row in inputs + candidate['inputs']), 'source/tool inputs unchanged after test')
        result = S.save(out / 'verification.json', dict(verified=True, production_object=S.artifact(production),
            candidate=S.artifact(args.candidate), machine=S.artifact(args.candidate.parent / 'verification.json'),
            native=S.artifact(out / 'native-verification.json'), fixture_manifest=manifest,
            case_count=native['case_count'], requests=native['requests'], all_owned_windows_classes_threads_closed=True,
            inputs_before_after_equal=True, source_ASM_replay_exact=True, inputs=inputs,
            GLFW_Java_GC_WGL_original_game_window_verified=False, elapsed_seconds=time.monotonic() - start))
        print(json.dumps(result), flush=True)
    except BaseException as error:
        S.save(out / 'first-failure.json', dict(error=repr(error), traceback=traceback.format_exc(), inputs=inputs))
        raise


def worker(args):
    out = args.output.resolve()
    source = json.loads((out / 'native-inputs.json').read_bytes())
    for row in [source['production_image'], source['production_object']]:
        S.checked(row)
    S.save(out / 'owned-native-job.json', dict(pid=os.getpid(), no_Guest=True, no_ShowWindow=True, no_external_window_control=True))
    cases, requests = native_cases(source['production_image']['path'], source['fixtures']['create-failure']['image']['path'],
                                    source['fixtures']['close-failure']['image']['path'])
    S.save(out / 'native-verification.json', dict(verified=True, production_object=source['production_object'],
        cases=cases, case_count=len(cases), requests=requests, all_owned_windows_classes_threads_closed=True,
        actual_Win32_hidden_windows=True, ShowWindow=False, desktop_input=False, Java_oops_or_GC=False,
        GLFW_ABI=False, WGL=False, original_client_window=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--ml64', type=Path, default=S.TOOLS / 'ml64.exe')
    parser.add_argument('--link', type=Path, default=S.TOOLS / 'link.exe')
    parser.add_argument('--sdk-lib', type=Path, default=S.SDK)
    parser.add_argument('--native-worker', action='store_true')
    arguments = parser.parse_args()
    if arguments.native_worker:
        worker(arguments)
    else:
        check(arguments.candidate is not None, '--candidate required')
        run(arguments)
