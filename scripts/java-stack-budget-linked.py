"""Check every native Java depth guard against the linked x64 code and unwind rows."""
import bisect
import re
import struct


GUARD = re.compile(rb'\x81([\x79\x7b])\x0c\x80\x00\x00\x00')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def branch(code, at, short):
    if code[at:at + 1] == bytes([short]):
        require(at + 2 <= len(code), 'Truncated short branch')
        return at + 2, at + 2 + struct.unpack_from('b', code, at + 1)[0]
    require(code[at:at + 2] == bytes([0x0f, short + 0x10]) and at + 6 <= len(code),
            'Missing conditional stack branch')
    return at + 6, at + 6 + struct.unpack_from('<i', code, at + 2)[0]


def verify(code, base, frames, helper, policy):
    """Use section-relative offsets until comparing to a PE symbol or frame."""
    starts = [row[0] for row in frames]
    require(starts and starts == sorted(set(starts)), 'Missing or unordered Win64 frames')
    seen = set()
    counts = dict(rcx=0, rbx=0)
    for match in GUARD.finditer(code):
        register = match[1]
        name = 'rcx' if register == b'\x79' else 'rbx'
        counts[name] += 1
        p, fast = branch(code, match.end(), 0x72)
        check = b'\x81' + register + b'\x0c' + struct.pack('<I', policy['max_depth'])
        require(code[p:p + 7] == check, 'Wrong depth ceiling or Context32 register')
        p, overflow = branch(code, p + 7, 0x73)
        require(code[p:p + 1] == b'\xe8' and p + 5 <= len(code)
                and base + p + 5 + struct.unpack_from('<i', code, p + 1)[0] == helper,
                'Wrong stack helper call')
        p, low = branch(code, p + 5, 0x72)
        require(p == fast and low == overflow, 'Depth checks disagree on continuation or denial')
        increment = b'\xff\x41\x0c' if name == 'rcx' else b'\xff\x43\x0c'
        require(code[p:p + 3] == increment, 'Wrong depth increment')
        idx = bisect.bisect_right(starts, base + match.start()) - 1
        require(idx >= 0 and idx not in seen and p + 3 <= overflow < len(code)
                and base + overflow < frames[idx][1], 'Depth check outside its own activation')
        seen.add(idx)
    require(policy['fast_depth'] == 128 and policy['max_depth'] == 256
            and policy['min_remaining'] == 1 << 20 and len(seen) == policy['sites'] > 0
            and {k: v for k, v in counts.items() if v} == policy['registers'],
            'Linked guard count or policy differs from the assembly input')
    return dict(sites=len(seen), **counts)
