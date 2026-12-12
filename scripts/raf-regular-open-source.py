"""Extend only the regular open operation of the installed Context32 RAF service."""
from pathlib import Path
import importlib.util
import struct


def load(name):
    spec = importlib.util.spec_from_file_location('raf_regular_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


C = load('raf-context-abi-source')
F = load('random-access-file-io-source')
R = load('verify-batch-frames')
A, require = C.A, C.A.require
OPEN = C.KERNEL.with_name('raf_regular_open.asm.inc')
MODES = (1, 2, 6, 10)
EDITS = (
    ("""rfs_open:
 cmp DWORD PTR [rsi+16],1
 jne rfs_unsupported
""", """rfs_open:
 mov ecx,DWORD PTR [rsi+16]
 mov DWORD PTR [rsp+260],ecx
 call boom_raf_regular_mode
 test eax,eax
 jz rfs_unsupported
"""),
    (""" mov rcx,rax
 mov edx,080000000h
 mov r8d,3
 xor r9d,r9d
 mov DWORD PTR [rsp+32],3
 mov DWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je rfs_open_failed
""", """ mov rcx,rax
 mov edx,DWORD PTR [rsp+260]
 call boom_raf_open_regular
 cmp rax,-1
 je rfs_open_failed
"""),
)


def binding(model, adapter, pinned):
    source = F.original_C(pinned)
    bits = source['open_mode_bits']
    require(bits == model['official_C']['open_mode_bits'] and
            (bits['O_RDONLY'], bits['O_RDWR'], bits['O_RDWR'] | bits['O_SYNC'],
             bits['O_RDWR'] | bits['O_DSYNC']) == MODES, 'Exact Java and Windows file mode values required')
    methods = [n for n in model['native_inventory'] if n['operation'] == 0]
    require(len(methods) == 1, 'A single original native open method is required')
    n = methods[0]
    require(n['owner'] == F.OWNER and n['class_id'] == model['owner'] and n['name'] == 'open0'
            and n['descriptor'] == '(Ljava/lang/String;I)V' and n['access'] == 258 and n['frame_flags'] == 32
            and n['loader'] == 'bootstrap' and n['source_id'] == 'jdk:java.base' and n['code_sha256'] is None
            and adapter.count(R.native_adapter(n['method'], n['class_id'], F.POOL, F.SERVICE, 0)) == 1,
            'Original RandomAccessFile.open0 frame and operation required')
    return dict(verified=True, native=n, source=source, regular_modes=list(MODES),
                temporary_delete_on_close_supported=False, write_operations_added=False,
                inputs=[*source['files'].values(), *[A.artifact(f) for f in
                        (__file__, C.__file__, F.__file__, R.__file__, C.KERNEL, OPEN)]])


def observe(io, clean_build, clean_pe, record):
    entry = io.read(record['execution'])
    build = io.read(entry['actual_build'])
    execution = io.read(entry['execution'])
    require(entry['verified'] and entry['diagnostic_only'] and build['diagnostic_only']
            and build['diagnostic_mode_rejection_only'] and build['clean_actual'] == clean_build
            and build['clean_PE'] == clean_pe and execution['Native_executed']
            and execution['actual_build'] == entry['actual_build'] and execution['actual_PE'] == entry['actual_PE']
            and io.read(entry['actual_PE'])['complete_named_relocation_closure']
            and [r for r in execution['reports'] if Path(r['path']).name == 'raf-request.bin'] == [record['report']],
            'Rejected open must come from the paired diagnostic image')
    values = struct.unpack('<6I', io.checked(record['report']).read_bytes())
    ctx = io.read(entry['observation'])['original_Context']
    require(list(values) == record['fields'] and values[:3] == (0x45444f4d, 2, 0)
            and (ctx['kind'], ctx['PC'], ctx['UID']) == (20, values[3], values[4]),
            'The clean pre-rejection context and returned Java location must agree')
    return execution['owned_PID']


def project(previous):
    legacy = C.KERNEL.read_text('utf8')
    selected, _ = C.project(legacy)
    extra = OPEN.read_text('utf8')+'\n'
    require(previous.count(selected) == 1 and previous.endswith('END\n')
            and 'boom_raf_regular_mode' not in previous and 'boom_raf_open_regular' not in previous,
            'The current RAF kernel must occur exactly once')
    # The upper half of the operation slot is unused. It is cleared on entry
    # and lives across reserve and path conversion, unlike volatile registers.
    require('[rsp+260]' not in selected and 'QWORD PTR [rsp+256]' not in selected
            and 'mov DWORD PTR [rsp+256],r9d' in selected, 'Expected the unchanged RAF stack layout')
    updated = selected
    for before, after in EDITS:
        require(updated.count(before) == 1 and after not in updated, 'Unexpected open instruction sequence')
        updated = updated.replace(before, after, 1)
    result = previous[:-4].replace(selected, updated, 1)+extra+'END\n'
    require(restore(result) == previous, 'Complete input assembly must be recoverable')
    return result


def restore(result):
    extra = OPEN.read_text('utf8')+'\n'
    require(result.endswith(extra+'END\n') and result.count(extra) == 1, 'Expected one complete mode helper')
    old = result[:-len(extra+'END\n')]+'END\n'
    for before, after in reversed(EDITS):
        require(old.count(after) == 1, 'Missing regular open call')
        old = old.replace(after, before, 1)
    selected, _ = C.project(C.KERNEL.read_text('utf8'))
    require(old.count(selected) == 1, 'The file owner, cleanup or Java error path changed')
    return old
