"""Bind ordinal-only AMD64 PE imports through the actual linked import library.

A MAP label alone does not identify an OS function. Qualify the short-import
member's symbol/DLL/ordinal, the PE lookup and IAT cells, and the complete FF25
thunk before adding a name to the relocation verifier. No image is modified.
"""
import hashlib
import struct


def require(value, message):
    if not value:
        raise ValueError(message)


def ordinal_member(blob, symbol):
    require(blob.startswith(b'!<arch>\n'), 'COFF archive signature required')
    at = 8
    matches = []
    while at < len(blob):
        require(at + 60 <= len(blob), 'Complete archive member header required')
        header = blob[at:at+60]
        require(header[58:] == b'`\n', 'Archive member header trailer differs')
        raw_size = header[48:58].strip()
        require(raw_size.isdigit(), 'Decimal archive member size required')
        size = int(raw_size)
        start = at + 60
        end = start + size
        require(end <= len(blob), 'Complete archive member body required')
        body = blob[start:end]
        if body.startswith(b'\0\0\xff\xff'):
            require(len(body) >= 20, 'Complete short-import header required')
            sig1, sig2, version, machine, stamp, length, ordinal, bits = struct.unpack_from('<4H2I2H', body)
            require(20 + length == len(body), 'Complete short-import string payload required')
            strings = body[20:].split(b'\0')
            require(len(strings) >= 3 and strings[-1] == b'', 'Terminated short-import names required')
            if strings[0] == symbol.encode('ascii'):
                require(version == 0 and machine == 0x8664 and bits == 0,
                        'Original AMD64 code import by ordinal, without reserved bits, required')
                require(len(strings) == 3 and strings[1] and ordinal > 0,
                        'Exactly one DLL name and a nonzero ordinal required')
                dll = strings[1].decode('ascii')
                require('/' not in dll and '\\' not in dll and dll.lower().endswith('.dll'), 'Bare import DLL identity required')
                matches.append(dict(symbol=symbol, dll=dll, ordinal=ordinal, member_offset=at,
                    member_bytes=size, member_SHA256=hashlib.sha256(body).hexdigest(), machine=machine))
        at = end
        if size & 1:
            require(at < len(blob) and blob[at:at+1] == b'\n', 'Archive even-byte padding required')
            at += 1
    require(at == len(blob) and len(matches) == 1, 'Unique requested ordinal import-library member required')
    return matches[0]


def ascii_z(image, rva):
    out = bytearray()
    for index in range(260):
        value = image.at(rva + index, 1)[0]
        if not value:
            return out.decode('ascii')
        out.append(value)
    raise ValueError('Bounded terminated PE DLL identity required')


def bind(image, library_blob, symbol, addresses):
    member = ordinal_member(library_blob, symbol)
    candidates = set(addresses)
    require(len(candidates) == 1 and all(type(value) is int and value >= 0 for value in candidates),
            'One actual relocation target for the import thunk required')
    thunk = next(iter(candidates))
    directory, size = image.directories[1]
    require(directory and size >= 40 and size % 20 == 0, 'Complete PE import descriptor directory required')
    matches = []
    terminated = False
    for offset in range(0, size, 20):
        lookup, stamp, forward, name, iat = struct.unpack('<5I', image.at(directory + offset, 20))
        if not any((lookup, stamp, forward, name, iat)):
            terminated = True
            break
        dll = ascii_z(image, name)
        if dll.casefold() != member['dll'].casefold():
            continue
        require(lookup and iat and stamp == 0 and forward == 0, 'Original unbound PE64 lookup/IAT descriptor required')
        ended = False
        for index in range(65536):
            value = struct.unpack('<Q', image.at(lookup + index*8, 8))[0]
            if not value:
                ended = True
                break
            if value >> 63:
                require(value & 0x7fffffffffff0000 == 0, 'Reserved PE64 ordinal bits must be zero')
                if value & 0xffff == member['ordinal']:
                    cell = iat + index*8
                    require(struct.unpack('<Q', image.at(cell, 8))[0] == value, 'Unbound actual IAT cell must equal ordinal lookup')
                    matches.append(dict(iat_rva=cell, lookup_rva=lookup + index*8, raw_lookup=value, descriptor_rva=directory+offset))
        require(ended, 'Complete terminated PE ordinal lookup table required')
    require(terminated and len(matches) == 1, 'Unique DLL-qualified actual ordinal IAT entry required')
    binding = matches[0]
    code = image.at(thunk, 6)
    require(code[:2] == b'\xff\x25' and thunk + 6 + struct.unpack_from('<i', code, 2)[0] == binding['iat_rva'],
            'Actual complete AMD64 FF25 thunk must address the qualified IAT cell')
    require(symbol not in image.iats or image.iats[symbol] == binding['iat_rva'], 'Existing named import binding differs')
    image.iats[symbol] = binding['iat_rva']
    return dict(verified=True, member=member, **binding, thunk_rva=thunk, thunk_hex=code.hex(),
                image_bytes_modified=False, only_verifier_name_index_extended=True,
                library_SHA256=hashlib.sha256(library_blob).hexdigest())
