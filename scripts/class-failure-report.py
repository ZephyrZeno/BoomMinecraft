"""Project and check a development-only class initialization failure report.

Descriptor64 ABI 2 publishes the four scalar context fields before state 3.
Read them after the application returns, before destroying startup resources.
"""
from pathlib import Path
import re
import struct


KERNEL = Path(__file__).resolve().parents[1] / 'native/probe/class_failure_collect.asm.inc'
COLLECT = 'boom_class_failure_collect'
SLOTS = 'boom_class_failure_slots'
REPORT = 'boom_class_failure_report'
FILE = 'boom-class-failures.bin'
MAGIC = 0x46494342
LIMIT = 1 << 20


def require(condition, message):
    if not condition:
        raise ValueError(message)


def directory(candidates):
    """Map keys are decimal class IDs. Addresses belong only to the prior build."""
    require(0 < len(candidates) <= LIMIT, 'Invalid descriptor count')
    ids = []
    for key, address in candidates.items():
        require(isinstance(key, str) and re.fullmatch(r'0|[1-9][0-9]{0,6}', key)
                and int(key) < LIMIT and type(address) is int and 0 < address < 1 << 32
                and address % 8 == 0, 'Invalid class descriptor')
        ids.append(int(key))
    require(len(set(candidates.values())) == len(ids), 'Alias in class descriptor list')
    return sorted(ids)


def project(entry, inventory):
    require(inventory['verified'] and not inventory['other'], 'Unverified class inventory')
    ids = directory(inventory['candidates'])
    symbols = [f'boom_class{i}' for i in ids]
    existing = set(re.findall(r'^EXTERN (boom_class\d+):BYTE$', entry, re.M))
    imports = ''.join(f'EXTERN {symbol}:BYTE\n' for symbol in symbols if symbol not in existing)
    table = ''.join(f' QWORD OFFSET {symbol}\n' for symbol in symbols)
    count = len(ids)
    require(entry.endswith('\nEND\n') and all(name not in entry for name in (REPORT, SLOTS, COLLECT)),
            'Incompatible entry')
    name = ','.join(str(ord(c)) for c in FILE)
    metadata = f""".const
ALIGN 8
PUBLIC {SLOTS}
{SLOTS} LABEL QWORD
{table}bcf_report_name WORD {name},0
.data?
ALIGN 8
PUBLIC {REPORT}
{REPORT} BYTE {32 + 20 * count} DUP(?)
bcf_bytes DWORD ?
"""
    # Keep the existing entry's error and file-handle cleanup paths.
    write = f""" lea rcx,{SLOTS}
 mov edx,{count}
 lea r8,{REPORT}
 call {COLLECT}
 mov bcf_bytes,eax
 lea rcx,bcf_report_name
 mov edx,040000000h
 mov r8d,1
 xor r9d,r9d
 mov DWORD PTR [rsp+32],1
 mov DWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je vpe_io_failed
 mov rbx,rax
 mov rcx,rax
 lea rdx,{REPORT}
 mov r8d,bcf_bytes
 lea r9,boom_vm_entry_written
 mov QWORD PTR [rsp+32],0
 call WriteFile
 test eax,eax
 jz vpe_close_failed
 mov eax,bcf_bytes
 cmp DWORD PTR [boom_vm_entry_written],eax
 jne vpe_close_failed
 mov rcx,rbx
 call CloseHandle
 test eax,eax
 jz vpe_io_failed
"""
    end = 'boom_process_entry ENDP\n'
    require(entry.count(end) == 1, 'Missing process entry')
    begin = entry.index('boom_process_entry PROC FRAME\n')
    pos = entry.rfind(' lea rcx,jwn_report_name\n', begin, entry.index(end))
    require(pos > begin and ' call WriteFile\n' in entry[begin:pos]
            and all(entry.count(label + ':\n') == 1 for label in ['vpe_io_failed', 'vpe_close_failed']),
            'Unverified entry reporting position')
    return imports + entry[:pos] + write + entry[pos:-4] + metadata + KERNEL.read_text('utf8') + 'END\n'


def verify_linked(image, symbols, candidates, image_base):
    """Check every relocated address and the final class ID at that address."""
    ids = directory(candidates)
    start = symbols[SLOTS]
    size = len(ids) * 8
    flags = image.virtual_section(start, size)['flags']
    require(flags & 0xe0000000 == 0x40000000, 'Mutable class directory')
    require(image.virtual_section(symbols[REPORT], 32 + 20 * len(ids))['flags'] & 0xe0000000 == 0xc0000000,
            'Expected a writable report buffer')
    slots = struct.iter_unpack('<Q', image.at(start, size))
    for cid, (address,) in zip(ids, slots, strict=True):
        rva = address - image_base
        require(rva == symbols['boom_class' + str(cid)] and rva > 0 and rva % 8 == 0,
                'Wrong relocated class descriptor')
        magic, version, state, owner, init, actual, _ = struct.unpack('<4IQ2I', image.at(rva, 32))
        require((magic, version, state, owner, actual) == (0x434c4153, 2, 0, 0, cid) and init > image_base
                and image.virtual_section(rva, 64)['flags'] & 0xe0000000 == 0xc0000000
                and image.virtual_section(init - image_base, 1)['flags'] & 0xe0000000 == 0x60000000,
                'Different class identifier, initializer or ABI')
    return dict(verified=True, count=len(ids), table=start, report=symbols[REPORT], collector=symbols[COLLECT])


def decode(data, candidates):
    ids = set(directory(candidates))
    require(len(data) >= 32, 'Missing class report header')
    magic, abi, count, unstarted, active, ready, failed, invalid = struct.unpack_from('<8I', data)
    require((magic, abi, count) == (MAGIC, 1, len(ids)) and not invalid
            and unstarted + active + ready + failed == count and len(data) == 32 + failed * 20,
            'Unexpected class report ABI, totals or length')
    rows = []
    last = -1
    for cid, kind, pc, uid, depth in struct.iter_unpack('<5I', memoryview(data)[32:]):
        require(cid in ids and cid > last and kind, 'Unexpected failed class or missing context')
        rows.append(dict(class_id=cid, kind=kind, PC=pc, UID=uid, depth=depth))
        last = cid
    return dict(count=count, unstarted=unstarted, active=active, ready=ready, failed=failed, rows=rows)
