"""Check original StringConcatFactory pools and their Windows x64 call sites in a linked image."""
import struct


HEADER = struct.Struct('<4I3Q8IQ')
PART = struct.Struct('<IIQQ')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def _pool(image, symbols, pool, plan, shape):
    parts, args = plan['parts'], plan['arguments']
    require(pool > 0 and pool % 8 == 0, 'Unaligned concat pool')
    header = HEADER.unpack(image.at(pool, HEADER.size))
    start = header[4] - image.base
    require(start > 0 and start % 8 == 0 and header == (
        0x4a434e43, 1, len(parts), len(args), image.base + start,
        image.base + symbols['boom_heap_ptr'], image.base + symbols[f"boom_layout{shape['class_id']}"],
        shape['value_offset'], shape['coder_offset'], shape['hash_offset'], shape['hash_is_zero_offset'],
        1, 0, 32, 0, 0), 'Linked concat header or String layout differs')
    text = start + max(1, len(parts)) * PART.size
    units = sum(len(p['utf16']) for p in parts if p['kind'] == 'literal')
    require((text + 2 * units + 7) & ~7 == pool, 'Concat rows and text must precede their pool')
    section = image.virtual_section(start, pool + HEADER.size - start)
    require(not section['flags'] & 0xa0000000, 'Concat data must be read-only and non-executable')
    if not parts:
        require(not any(image.at(start, PART.size)), 'Invalid empty concat sentinel')
    argument = 0
    for index, part in enumerate(parts):
        row = PART.unpack(image.at(start + index * PART.size, PART.size))
        if part['kind'] == 'literal':
            literal = part['utf16']
            require(literal and row == (0, 0, image.base + text, len(literal)),
                    'Linked concat literal address or length differs')
            encoded = struct.pack(f'<{len(literal)}H', *literal)
            require(image.at(text, len(encoded)) == encoded, 'Linked UTF-16 literal differs')
            text += len(encoded)
        else:
            require(part['kind'] == 'argument' and part['index'] == argument < len(args)
                    and 1 <= part['operation'] <= 5 and row == (part['operation'], argument, 0, 0),
                    'Linked concat argument order or operation differs')
            argument += 1
    require(argument == len(args), 'Missing concat arguments')
    return start, pool + HEADER.size, units


def _runtime_call(image, entry, end, pool, runtime):
    # The generated thunk passes the pool in R8 just before calling the assembly runtime.
    require(end > entry and image.virtual_section(entry, end - entry)['flags'] & 0x20000000,
            'Expected an executable concat thunk')
    code = image.at(entry, end - entry)
    prefix = b'\x4c\x8d\x05'
    hits = []
    at = code.find(prefix)
    while at >= 0:
        if at + 12 <= len(code) and code[at+7] == 0xe8:
            data = entry + at + 7 + struct.unpack_from('<i', code, at + 3)[0]
            call = entry + at + 12 + struct.unpack_from('<i', code, at + 8)[0]
            hits.append((data, call))
        at = code.find(prefix, at + 1)
    require(hits == [(pool, runtime)], 'Concat thunk does not use the expected pool and runtime')


def verify(image, symbols, proof, changes, contract):
    """Recheck the exact data selected from the original recipes after relocation."""
    sites = changes['selected_String_concat_sites']
    require(sites and proof['complete_cached_data_replay'] and proof['original_recipe_and_conversions_replayed']
            and not proof['writable_data'] and proof['sites'] == sorted(sites)
            and sorted(proof['exports']) == sorted(label + '_pool' for label in sites)
            and sites.keys() == changes['selected_concat_data_sha256'].keys(),
            'Incomplete concat source selection')
    require((contract['abi'], contract['pool_bytes'], contract['context_bytes']) == (1, HEADER.size, 32),
            'Unsupported concat runtime layout')
    entries = {symbols[name] for name in sites}
    frames = [(start, end) for start, end, _ in image.frames if start in entries]
    require(len(entries) == len(frames) == len(sites) and entries == dict(frames).keys(),
            'Missing or ambiguous concat unwind entry')
    ends = dict(frames)
    spans, units = [], 0
    for label, site in sites.items():
        require(site['label'] == label and site['opcode'] == 186 and site['diagnostic'] is None,
                'Expected an original invokedynamic concat site')
        pool = symbols[label + '_pool']
        start, end, size = _pool(image, symbols, pool, site['plan'], contract['source_layout'])
        spans.append((start, end))
        units += size
        entry = symbols[label]
        _runtime_call(image, entry, ends[entry], pool, symbols['boom_java_concat'])
    spans.sort()
    require(all(end <= following for (_, end), (following, _) in zip(spans, spans[1:])),
            'Overlapping concat pools')
    return dict(sites=len(sites), parts=sum(len(s['plan']['parts']) for s in sites.values()),
                utf16_units=units)
