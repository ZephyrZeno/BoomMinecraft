"""Specialize the assembly process heap and preserve its exit-time counters.

Use only on the development entry with the directory ownership report. The
extra receipt survives early termination of the normal report sequence. Neither
the caller's Context nor the existing owner result is replaced.
"""
import struct


DEFAULT_BYTES = 128 << 20
# Only an explicitly specialized runtime may create a heap above the original limit.
RETRY_BYTES = 1536 << 20
HEAP_CALL = ' mov ecx,134217728\n call boom_heap_create\n test rax,rax\n jz vpe_capture\n'
HEAP_STATS = 'vpe_heap_stats:\n test rbx,rbx\n jz vpe_report\n'
DIRECTORY = 'vpe_report:\n call boom_windows_directory_write_report\n'
FAILURE_CHECK = ' test eax,eax\n jnz vpe_io_failed\n'
END = 'boom_process_entry ENDP\n'
SNAPSHOT = ''.join(f' mov rax,QWORD PTR [rbx+{src}]\n mov QWORD PTR [boom_entry_heap_status+{dest}],rax\n'
                   for src, dest in zip((16, 48, 56, 64, 72, 80), range(16, 64, 8), strict=True))
COUNTERS = (12, 16, 20, 32, 544, 548, 552, 64, 68, 80)
EXIT_FIELDS = ''.join(f' mov edx,DWORD PTR [boom_vm_entry_report+{src}]\n'
                      f' mov DWORD PTR [boom_entry_heap_status+{dest}],edx\n'
                      for src, dest in zip(COUNTERS, range(64, 104, 4), strict=True))
WRITE = ' call boom_entry_heap_write\n'
WRITER = """\
.data
ALIGN 8
PUBLIC boom_entry_heap_status
boom_entry_heap_status DWORD 050454842h,1,112,@BUDGET@
 QWORD 6 DUP(0)
 DWORD 12 DUP(0)
.const
ALIGN 2
boom_entry_heap_filename WORD 101,110,116,114,121,45,104,101,97,112,46,98,105,110,0
.code
boom_entry_heap_write PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,64
 .allocstack 64
 .endprolog
 mov DWORD PTR [boom_entry_heap_status+104],eax
@EXIT_FIELDS@ lea rcx,boom_entry_heap_filename
 mov edx,040000000h
 mov r8d,1
 xor r9d,r9d
 mov DWORD PTR [rsp+32],1
 mov DWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je veh_return
 mov rbx,rax
 mov rcx,rax
 lea rdx,boom_entry_heap_status
 mov r8d,112
 lea r9,[rsp+56]
 mov QWORD PTR [rsp+32],0
 call WriteFile
 mov rcx,rbx
 call CloseHandle
veh_return:
 mov eax,DWORD PTR [boom_entry_heap_status+104]
 add rsp,64
 pop rbx
 ret
boom_entry_heap_write ENDP
""".replace('@EXIT_FIELDS@', EXIT_FIELDS)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _check_budget(budget, *, expanded=False):
    require(type(budget) is int and budget % 4096 == 0
            and (4096 <= budget <= 1 << 30 or expanded and budget == RETRY_BYTES),
            'An aligned heap budget within boom_heap_create limits is required')


def _creation(budget):
    return ('PUBLIC boom_entry_heap_budget\nboom_entry_heap_budget LABEL BYTE\n'
            + HEAP_CALL.replace(str(DEFAULT_BYTES), str(budget)))


def project(source, budget):
    _check_budget(budget)
    anchors = ('boom_process_entry PROC FRAME\n', HEAP_CALL, ' call boom_vm_call_game_main\n', HEAP_STATS,
               DIRECTORY + FAILURE_CHECK, END)
    require(all(source.count(item) == 1 for item in anchors) and 'boom_entry_heap_' not in source
            and source.count(' call boom_heap_create\n') == 1, 'Expected a single original assembly process entry')
    offsets = [source.index(item) for item in anchors]
    require(offsets == sorted(offsets), 'Heap creation, original Main and teardown order changed')
    create = _creation(budget)
    changes = [(HEAP_CALL, create), (HEAP_STATS, HEAP_STATS + SNAPSHOT),
               (DIRECTORY, DIRECTORY + WRITE), (END, END + WRITER.replace('@BUDGET@', str(budget)))]
    output = source
    for before, after in changes:
        output = output.replace(before, after, 1)
    original = output
    for before, after in reversed(changes):
        original = original.replace(after, before, 1)
    require(original == source and DIRECTORY + WRITE + FAILURE_CHECK in output, 'Irreversible entry specialization')
    return output


def resize(source, previous, budget, *, expanded=False):
    """Change the heap and its receipt together on an already specialized assembly entry."""
    _check_budget(previous, expanded=expanded)
    _check_budget(budget, expanded=expanded)
    create = _creation(previous)
    writer = END + WRITER.replace('@BUDGET@', str(previous))
    anchors = ('boom_process_entry PROC FRAME\n', create, ' call boom_vm_call_game_main\n',
               HEAP_STATS + SNAPSHOT, 'vpe_report:\n', DIRECTORY.split('\n', 1)[1] + WRITE + FAILURE_CHECK, writer)
    require(all(source.count(item) == 1 for item in anchors)
            and source.count(' call boom_heap_create\n') == 1
            and source.count('boom_entry_heap_status DWORD ') == 1,
            'Expected one specialized entry with matching heap and receipt')
    offsets = [source.index(item) for item in anchors]
    require(offsets == sorted(offsets), 'Heap creation, original Main and teardown order changed')
    return source.replace(create, _creation(budget), 1).replace(
        writer, END + WRITER.replace('@BUDGET@', str(budget)), 1)


def verify_linked(image, symbols, budget):
    entry, slot = symbols['boom_entry_heap_budget'], symbols['boom_entry_heap_status']
    require(image.at(entry, 6) == struct.pack('<BIB', 0xb9, budget, 0xe8),
            'Heap budget or creation call differs')
    require(image.at(slot, 112) == struct.pack('<4I', 0x50454842, 1, 112, budget) + bytes(96),
            'Initial entry heap counters differ')
    return dict(budget=budget, create_RVA=entry, status_RVA=slot)


def decode(raw, budget):
    _check_budget(budget, expanded=True)
    require(len(raw) == 112, 'Incomplete entry heap receipt')
    magic, version, length, requested, *values = struct.unpack('<4I6Q12I', raw)
    require((magic, version, length, requested) == (0x50454842, 1, 112, budget),
            'Unrecognized entry heap receipt or different requested capacity')
    capacity, allocated, live, peak, collections, freed = values[:6]
    # Read the prior pointer and packed worklists as well as the in-block mark stack.
    payload = budget - 128
    capacities = (payload // 5 * 4 & ~15, payload // 9 * 8 & ~15, payload)
    if budget == RETRY_BYTES:
        capacities = (payload,)
    require(capacity in capacities and live * 32 <= allocated <= peak <= capacity
            and values[-1] == 0, 'Invalid heap counters or reserved field')
    return dict(budget=budget, capacity=capacity, allocated=allocated, remaining=capacity - allocated, live=live,
                peak=peak, collections=collections, freed=freed, kind=values[6], PC=values[7], UID=values[8],
                diagnostic=values[9], Main=values[10:13], cleanup=values[13], native_error=values[14],
                exit_before_reports=values[15], directory_report_status=values[16])
