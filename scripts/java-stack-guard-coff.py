"""Bind each projected Java stack check to its AMD64 function before linking."""
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = _load('java-stack-budget-source')
LINKED = _load('java-stack-budget-linked')
FRAGMENTS = _load('retained-coff-fragments')
require = SOURCE.require
HELPER = SOURCE.HELPER.decode('ascii')


def declarations(raw, policy):
    """Derive the required public entry and register from every original guard."""
    _, original = SOURCE.project(raw, policy['sites'])
    require(original == policy, 'Stale Java stack policy')
    expected = {}
    for match in SOURCE.GUARD.finditer(raw):
        proc = raw.rfind(b' PROC', 0, match.start())
        name = raw[raw.rfind(b'\n', 0, proc) + 1:proc].decode('ascii')
        require(name not in expected, 'Multiple stack guards in a Java frame')
        expected[name] = match[1].decode('ascii')
    return expected


def _guard(code, match, end):
    reg = match[1]
    at, fast = LINKED.branch(code, match.end(), 0x72)
    ceiling = b'\x81' + reg + b'\x0c' + struct.pack('<I', SOURCE.MAX_DEPTH)
    require(code.startswith(ceiling, at), 'Wrong Java depth ceiling or register')
    at, overflow = LINKED.branch(code, at + len(ceiling), 0x73)
    require(code.startswith(b'\xe8\0\0\0\0', at), 'Missing clean REL32 call to stack helper')
    stop, low = LINKED.branch(code, at + 5, 0x72)
    inc = b'\xff\x41\x0c' if reg == b'\x79' else b'\xff\x43\x0c'
    require(stop == fast and code.startswith(inc, stop) and low == overflow
            and stop + len(inc) <= overflow < end, 'Stack guard escaped its frame or changed continuation')
    return at + 1, stop + len(inc)


def verify(coff, expected):
    """Check complete WIN64 frame coverage, branch targets and helper relocations."""
    require(expected and all(reg in ('rcx', 'rbx') for reg in expected.values()), 'Invalid guard set')
    functions = FRAGMENTS.runtime_functions(coff)
    owners = {}
    for name in expected:
        symbol = coff.public.get(name)
        require(symbol and symbol[0] == name and symbol[4] == 2, 'Missing public guarded method')
        key = symbol[2], symbol[1]
        require(key in functions and key not in owners, 'Missing or shared guarded unwind range')
        owners[key] = name

    seen = set()
    for section in coff.sections.values():
        if not section['flags'] & 0x20000000 or not section['size']:
            continue
        sid = section['id']
        starts = sorted(offset for seg, offset in functions if seg == sid)
        code = coff.bytes(section, 0, section['size'])
        require(len(code) == section['size'], 'Truncated code section')
        guards, calls = [], set()
        for match in LINKED.GUARD.finditer(code):
            index = bisect_right(starts, match.start()) - 1
            require(index >= 0, 'Unframed stack guard')
            key = sid, starts[index]
            end, unwind = functions[key]
            require(end <= (starts[index + 1] if index + 1 < len(starts) else len(code)),
                    'Overlapping or truncated stack frame')
            name = owners.get(key)
            reg = 'rcx' if match[1] == b'\x79' else 'rbx'
            require(name in expected and name not in seen and expected[name] == reg,
                    'Wrong method, register or duplicate stack check')
            info = FRAGMENTS.unwind(coff, unwind)
            require(len(info) >= 4 and len(info) == (4 + 2 * info[2] + 3) & ~3
                    and key[1] + info[1] <= match.start(), 'Guard precedes end of prologue')
            at, stop = _guard(code, match, end)
            calls.add(at)
            guards.append((match.start(), stop))
            seen.add(name)

        # A relocation into any other byte of a guard could change the branches
        # during linking even when the unrelocated instruction bytes are exact.
        ends = [stop for _, stop in guards]
        for pos, kind, width, symbol in coff.relocations(section):
            index = bisect_right(ends, pos)
            if symbol[0] == HELPER or (index < len(guards) and pos + width > guards[index][0]):
                require(pos in calls and (kind, width) == (4, 4) and symbol == (HELPER, 0, 0, 0, 2),
                        'Unexpected relocation in a Java guard')
                calls.remove(pos)
        require(not calls, 'Missing stack helper relocation')
    require(seen == expected.keys(), 'Incomplete Java guard coverage')
    return dict(sites=len(seen), registers=dict(Counter(expected.values())),
                helper_sha256=sha256(SOURCE.STACK_CHECK).hexdigest())
