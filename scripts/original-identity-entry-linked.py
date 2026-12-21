"""Match the Win64 System.identityHashCode entry with the linked nonmoving heap provider."""
import struct


def require(ok, message):
    if not ok:
        raise ValueError(message)


def _relative(body, base, offset, target):
    require(offset + 4 <= len(body) and base + offset + 4 + struct.unpack_from('<i', body, offset)[0] == target,
            'Different linked identity provider operand')


def _entry(body, start, symbols, cid):
    """The wrapper initializes System and tail-calls the shared provider with operation one."""
    hx = bytes.fromhex
    require(len(body) == 87 and body[:27] == hx('4883ec38 48894c2420 4889542428 4885c9 742e 833900 7529 488d0d')
            and body[31:37] == hx('488b542420 e8')
            and body[41:56] == hx('85c0 7514 488b4c2420 488b542428 e8')
            and body[60:75] == hx('4883c438 c3 33c0 4883c438 c3 4c8d05')
            and body[79:86] == hx('41b9 01000000 eb'), 'Wrong native identity wrapper or operation')
    _relative(body, start, 27, symbols['boom_class' + str(cid)])
    _relative(body, start, 37, symbols['boom_class_ensure32'])
    _relative(body, start, 56, start + 72)
    _relative(body, start, 75, symbols['boom_provider_identity_pool'])
    require(start + len(body) + struct.unpack_from('<b', body, 86)[0] == symbols['boom_provider_identity_service'],
            'Wrong native identity service')


def _service(body, start, symbols):
    """Bind the null result, heap membership and runtime type checks to the assembly implementation."""
    hx = bytes.fromhex
    require(len(body) == 198 and body[:140] == hx(
        '535657 4883ec30 488bd9 498bf8 4885db 0f84a6000000 833b00 0f859d000000 '
        '4885d2 0f848e000000 4885ff 0f8485000000 813f4844494a 757d 837f0401 7577 '
        '48837f0801 7570 48837f1000 7469 48837f1800 7462 4183f901 775c '
        '488b32 4885f6 750d 4585c9 7555 c70304000000 eb4d '
        '488b4f10 488b09 4885c9 743b 813950414548 7533 83790401 752d 488bd6')
        and body[145:159] == hx('85c0 7421 488bce 488b5718 4c8bc3')
        and body[164:175] == hx('4885c0 7413 488bcb 488bd6')
        and body[180:] == hx('eb08 c70307000000 33c0 4883c430 5f5e5b c3'),
        'Unexpected null, heap or type handling in identity provider')
    for at, name in ((140, 'boom_heap_contains'), (159, 'boom_runtime_type'), (175, 'boom_identity_hash')):
        require(body[at] == 0xe8, 'Missing identity kernel call')
        _relative(body, start, at + 1, symbols[name])


def verify(image, symbols, provider):
    require(provider['loader'] == 'bootstrap' and provider['owner'] == 'java/lang/System'
            and provider['source_id'] == 'jdk:java.base' and provider['name'] == 'identityHashCode'
            and provider['descriptor'] == '(Ljava/lang/Object;)I' and provider['access'] == 0x109
            and provider['operation'] == 1, 'Expected bootstrap System.identityHashCode')
    entry = symbols['boom_m' + str(provider['method'])]
    service = symbols['boom_provider_identity_service']
    pool = symbols['boom_provider_identity_pool']
    frames = [(lo, hi) for lo, hi, _ in image.frames if lo in (entry, service)]
    require(sorted(frames) == sorted([(entry, entry + 72), (service, service + 198)]),
            'Unexpected native identity unwind range')
    for base, size in ((entry, 87), (service, 198)):
        require(image.virtual_section(base, size)['flags'] & 0xa0000000 == 0x20000000,
                'Expected read-only executable identity code')
    require(pool % 8 == 0 and image.virtual_section(pool, 32)['flags'] & 0xe0000000 == 0x40000000
            and struct.unpack('<4I2Q', image.at(pool, 32)) ==
            (0x4a494448, 1, 1, 0, image.base + symbols['boom_heap_ptr'], image.base + symbols['boom_runtime_type_map']),
            'Wrong identity pool, nonmoving flag or heap metadata')
    _entry(image.at(entry, 87), entry, symbols, provider['class_id'])
    _service(image.at(service, 198), service, symbols)
    return dict(verified=True, UID=provider['method'], entry_RVA=entry, service_RVA=service,
                pool_RVA=pool, hash_RVA=symbols['boom_identity_hash'], execution_inferred=False)
