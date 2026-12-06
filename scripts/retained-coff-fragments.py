"""Compare named Code/data fragments when a retained object also owns other code.

COFF layout and symbol indexes may differ. Every byte outside relocation cells,
every named relocation/addend and each selected function's unwind record must
agree. This reads objects; it does not disassemble, execute or modify them.
"""
import struct


def require(value, why):
    if not value:
        raise ValueError(why)


def runtime_functions(coff):
    result = {}
    for section in coff.sections.values():
        if section['name'] != '.pdata':
            continue
        require(section['size'] % 12 == 0, 'Complete COFF runtime function table')
        relocations = {row[0]: row for row in coff.relocations(section)}
        for at in range(0, section['size'], 12):
            values = struct.unpack('<3I', coff.bytes(section, at, 12))
            target = []
            for index in range(3):
                _, kind, width, symbol = relocations[at+4*index]
                require(kind == 3 and width == 4 and symbol[2] > 0, 'Exact runtime function address relocation')
                target.append((symbol[2], symbol[1]+values[index]))
            require(target[0][0] == target[1][0] and target[0][1] < target[1][1], 'Ordered Code range')
            require(target[0] not in result, 'Unique function begin')
            result[target[0]] = (target[1][1], target[2])
    return result


def unwind(coff, location):
    section = coff.sections[location[0]]
    require(section['name'] == '.xdata', 'Original xdata section')
    header = coff.bytes(section, location[1], 4)
    require(header[0] & 7 == 1 and header[0] >> 3 == 0, 'Plain original Windows x64 unwind record')
    length = (4+2*header[2]+3)//4*4
    require(not any(location[1] <= at < location[1]+length for at, *_ in coff.relocations(section)), 'Unwind bytes have no extra relocation')
    return coff.bytes(section, location[1], length)


def region(coff, name, length):
    require(name in coff.public, 'Actual public fragment: '+name)
    symbol = coff.public[name]
    section = coff.sections[symbol[2]]
    start, end = symbol[1], symbol[1]+length
    require(length > 0 and end <= section['size'] and section['start'] != 0, 'Complete initialized Code/data fragment')
    raw = bytearray(coff.bytes(section, start, length))
    entries = []
    for at, kind, width, target in coff.relocations(section):
        if at >= end or at+width <= start:
            continue
        require(start <= at and at+width <= end, 'Relocation cannot cross a fragment boundary')
        offset = at-start
        addend = bytes(raw[offset:offset+width])
        entries.append((offset, kind, width, target[0], addend.hex()))
        raw[offset:offset+width] = bytes(width)
    return bytes(raw), entries, section['flags']


def compare(actual, replay, *, functions, data):
    actual_functions = runtime_functions(actual)
    replay_functions = runtime_functions(replay)
    checked = []
    for name in functions:
        require(name in actual.public and name in replay.public, 'Same public original function')
        left, right = actual.public[name], replay.public[name]
        require((left[2], left[1]) in actual_functions and (right[2], right[1]) in replay_functions, 'Whole original function unwind ranges')
        left_end, left_unwind = actual_functions[left[2], left[1]]
        right_end, right_unwind = replay_functions[right[2], right[1]]
        length = right_end-right[1]
        require(left_end-left[1] == length and region(actual, name, length) == region(replay, name, length), 'Every Code byte and named relocation agrees: '+name)
        require(unwind(actual, left_unwind) == unwind(replay, right_unwind), 'Whole function unwind record agrees: '+name)
        checked.append(dict(symbol=name, bytes=length, kind='whole_function', unwind_equal=True))
    for name, length in data.items():
        require(region(actual, name, length) == region(replay, name, length), 'Every data byte and named relocation agrees: '+name)
        checked.append(dict(symbol=name, bytes=length, kind='complete_data_record'))
    return dict(verified=True, fragments=checked, functions=len(functions), data_records=len(data),
                all_Code_data_bytes_named_relocations_addends_permissions_and_unwind_equal=True,
                full_objects_byte_equal_claimed=False, Native_executed=False)
