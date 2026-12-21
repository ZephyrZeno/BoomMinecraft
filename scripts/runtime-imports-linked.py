"""Discover the assembly runtime imports of a linked Windows x64 image."""
import struct


DLL = 'boom-runtime.dll'


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _name(image, rva):
    start = image.offset(rva)
    end = image.data.find(b'\0', start, start + 65536)
    _require(end > start, 'Expected a terminated import name')
    return image.at(rva, end - start + 1)[:-1].decode('ascii')


def runtime_slots(image, exports):
    """Find named imports owned by the supplied runtime and match their IAT slots."""
    start, size = image.directories[1]
    _require(start and 20 <= size <= 4096 * 20, 'Invalid PE import directory')
    names, slots = {}, set()
    for pos in range(start, start + size - 19, 20):
        row = struct.unpack('<5I', image.at(pos, 20))
        if not any(row):
            _require(names, 'Assembly runtime import descriptor missing')
            return names
        lookup, _, _, module, first = row
        _require(first and module, 'Incomplete PE import descriptor')
        if _name(image, module).casefold() != DLL:
            continue
        for index in range(65536):
            value, = struct.unpack('<Q', image.at((lookup or first) + 8 * index, 8))
            if not value:
                break
            _require(value <= 0xffffffff - 2, 'Named runtime imports required')
            name = _name(image, value + 2)
            slot = first + 8 * index
            _require(name in exports, 'Runtime DLL does not export ' + name)
            _require(name not in names and slot not in slots, 'Repeated runtime import or IAT slot')
            _require(image.iats.get(name) == slot, 'Runtime IAT differs for ' + name)
            _require(image.at(slot, 8) == struct.pack('<Q', value), 'Runtime lookup and IAT disagree')
            names[name] = slot
            slots.add(slot)
        else:
            raise ValueError('Unterminated runtime lookup table')
    raise ValueError('Unterminated PE import directory')


def verify(image, exports, symbols, *, required=()):
    """Verify linked call thunks and direct IAT references, including previous batches."""
    slots = runtime_slots(image, exports)
    missing = set(required).difference(slots)
    _require(not missing, 'Required runtime imports missing ' + repr(sorted(missing)))
    imports = {}
    for name, slot in slots.items():
        # Calls through __imp_* can be linked without a separate jump thunk.
        direct = '__imp_' + name
        _require(name in symbols or direct in symbols, 'Missing runtime symbol for ' + name)
        if direct in symbols:
            _require(symbols[direct] == slot, 'Wrong linked IAT slot for ' + name)
        thunk = symbols.get(name)
        if name in symbols:
            _require(type(thunk) is int and thunk > 0, 'Invalid linked thunk for ' + name)
            _require(image.virtual_section(thunk, 6)['flags'] & 0xa0000000 == 0x20000000,
                     'Runtime thunk must be executable and read-only')
            op, delta = struct.unpack('<2si', image.at(thunk, 6))
            _require(op == b'\xff\x25' and thunk + 6 + delta == slot, 'Wrong runtime thunk for ' + name)
        imports[name] = dict(module=DLL, iat=slot, thunk=thunk)
    return imports
