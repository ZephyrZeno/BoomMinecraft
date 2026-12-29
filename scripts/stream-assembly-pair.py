"""Feed an exact assembly projection to two local ML64 runs through a byte pipe.

One temporary COFF file is live at a time. The returned bytes can be consumed
by a linker or a delta writer. No game code executes in the Python producer.
"""
from concurrent.futures import Future, ThreadPoolExecutor
from threading import Event
from hashlib import sha256
import importlib.util
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time
import uuid


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PAIR = _load('compact-assembly-pair')
check = PAIR._check
CHUNK = 1 << 20
PIPE_ACCESS_OUTBOUND = 2
PIPE_REJECT_REMOTE_CLIENTS = 8


def _send(handle, reader, ready, source):
    """Arm the writer before ML64 opens the pipe. Only feed the spawned reader."""
    import _winapi as win
    import ctypes as c
    from ctypes import wintypes as w

    kernel = c.WinDLL('kernel32', use_last_error=True)
    get_pid = kernel.GetNamedPipeClientProcessId
    get_pid.argtypes = (w.HANDLE, c.POINTER(w.ULONG))
    get_pid.restype = w.BOOL
    flush = kernel.FlushFileBuffers
    flush.argtypes = (w.HANDLE,)
    flush.restype = w.BOOL
    pid = w.ULONG()
    ready.set()
    try:
        win.ConnectNamedPipe(handle)
    except OSError as exc:
        if exc.winerror != 535:  # ERROR_PIPE_CONNECTED
            raise
    if not get_pid(handle, c.byref(pid)):
        raise c.WinError(c.get_last_error())
    check(pid.value == reader.result(), 'Unexpected assembly pipe reader')
    # ML64 can treat a gap between writes as EOF. Submit the complete byte
    # sequence in one operation, even though the pipe buffer is much smaller.
    sent, error = win.WriteFile(handle, source)
    check(not error and sent == len(source), 'Short assembly input write')
    if not flush(handle):
        raise c.WinError(c.get_last_error())
    return sent


def _run_pipe(assembler, source, obj, stream, timeout):
    import _winapi as win

    log = stream.name

    pipe = r'\\.\pipe\boom_ml64_' + uuid.uuid4().hex + '.asm'
    flags = PIPE_ACCESS_OUTBOUND | win.FILE_FLAG_FIRST_PIPE_INSTANCE
    handle = win.CreateNamedPipe(pipe, flags, PIPE_REJECT_REMOTE_CLIENTS, 1, CHUNK, 0, 1000, 0)
    deadline = time.monotonic() + timeout
    cwd = obj.parent
    reader, ready = Future(), Event()
    try:
        with ThreadPoolExecutor(max_workers=1) as sender:
            future = sender.submit(_send, handle, reader, ready, source)
            try:
                check(ready.wait(min(10, timeout)), 'ML64 input writer failed to start')
                with subprocess.Popen([str(assembler), '/nologo', '/c', '/Fo' + str(obj), pipe],
                                      stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT,
                                      creationflags=subprocess.CREATE_NO_WINDOW, cwd=cwd,
                                      env=dict(os.environ, TEMP=str(cwd), TMP=str(cwd))) as child:
                    reader.set_result(child.pid)
                    try:
                        while not future.done():
                            if time.monotonic() >= deadline:
                                raise TimeoutError('ML64 input deadline exceeded')
                            if child.poll() is not None:
                                raise RuntimeError(f'ML64 stopped before reading the input, see {log}')
                            time.sleep(0.02)
                        future.result(timeout=max(0, deadline - time.monotonic()))
                        win.CloseHandle(handle)
                        handle = None
                        status = child.wait(timeout=max(0, deadline - time.monotonic()))
                        check(status == 0, f'ML64 failed, see {log}')
                    except BaseException:
                        if child.poll() is None:
                            child.kill()
                        raise
            finally:
                if not reader.done():
                    reader.cancel()
                if handle is not None and not future.done():
                    # Wake ConnectNamedPipe if the child failed before opening
                    # the pipe. _send checks the client PID before any write.
                    try:
                        wake = win.CreateFile(pipe, win.GENERIC_READ, 0, 0, win.OPEN_EXISTING, 0, 0)
                    except OSError:
                        pass
                    else:
                        win.CloseHandle(wake)
    finally:
        if handle is not None:
            win.CloseHandle(handle)


def _run(assembler, source, obj, log, timeout):
    """Retry a disconnected ML64 input once, with a fresh pipe under the same deadline."""
    deadline = time.monotonic() + timeout
    tool = PAIR._digest(assembler)
    with log.open('xb') as stream:
        try:
            _run_pipe(assembler, source, obj, stream, timeout)
            return
        except BrokenPipeError as exc:
            if getattr(exc, 'winerror', None) != 109:
                raise
        # _run_pipe has joined the writer and closed the child and pipe handles.
        # Never let a partial first output satisfy the second invocation.
        if os.path.lexists(obj):
            check(obj.resolve(strict=True) == obj and obj.is_file(), 'Unexpected partial assembler output')
            obj.unlink()
        check(PAIR._digest(assembler) == tool, 'Assembler changed after pipe disconnect')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('ML64 input deadline exceeded')
        stream.write(b'\nML64 input pipe disconnected (109), retrying once\n')
        stream.flush()
        _run_pipe(assembler, source, obj, stream, remaining)


def replay_digest(data, output):
    """Compare separate ML64 runs whose CodeView S_OBJNAME paths differ.

    This supplemental digest accepts a final, non-relocatable .debug$S with
    exactly one object name and compiler record. Keep the compiler bytes and
    the entire section, relocation, symbol and string data outside that name.
    """
    check(len(data) >= 20, 'Missing ML64 COFF header')
    machine, count, _, table, symbols, optional, _ = struct.unpack_from('<HHIIIHH', data)
    headers = 20 + 40 * count
    strings = table + 18 * symbols
    check(machine == 0x8664 and count and not optional and headers <= table
          and strings + 4 <= len(data) and struct.unpack_from('<I', data, strings)[0] == len(data) - strings,
          'Invalid ML64 COFF boundaries')
    debug = headers - 40
    name, virtual, address, size, offset, reloc, lines, nrel, nlines, flags = struct.unpack_from(
        '<8sIIIIIIHHI', data, debug)
    # With an odd section end, ML64 can insert one zero byte to align the symbol table.
    section_end = offset + size
    check(name == b'.debug$S' and flags == 0x42100040 and not any((virtual, address, reloc, lines, nrel, nlines))
          and offset >= headers and size >= 24 and (section_end == table or
          section_end & 1 and section_end + 1 == table and data[section_end] == 0), 'Expected final CodeView section')
    for at in range(20, debug, 40):
        n, start, ptr, line, num, nl, attrs = struct.unpack_from('<IIIIHHI', data, at + 16)
        check(not line and not nl and (not start or headers <= start <= offset - n),
              'Unexpected runtime section extent')
        if attrs & 0x01000000:
            check(num == 65535 and headers <= ptr <= offset - 10, 'Invalid relocation overflow')
            num, = struct.unpack_from('<I', data, ptr)
        check((not num and not ptr) or (num and headers <= ptr <= offset - 10 * num),
              'Unexpected runtime relocation extent')

    signature, kind, used, length, record, reserved = struct.unpack_from('<IIIHHI', data, offset)
    compiler = offset + 14 + length
    end = offset + 12 + used
    path = os.fsencode(output)
    check((signature, kind, record, reserved) == (4, 0xf1, 0x1101, 0)
          and length == 7 + len(path) and data[offset + 20:compiler] == path + b'\0'
          and compiler + 4 <= end <= section_end and section_end - end < 4 and not any(data[end:section_end]),
          'Invalid CodeView object path or alignment')
    length, record = struct.unpack_from('<HH', data, compiler)
    check(record == 0x113c and compiler + 2 + length == end, 'Expected one CodeView compiler record')

    # Only the debug section definition has a path-dependent auxiliary size.
    symbol = struct.pack('<8sIhHBB', name, 0, count, 0, 3, 1)
    aux = data.find(symbol, table, strings)
    check(aux >= table and (aux - table) % 18 == 0 and aux + 36 <= strings
          and data.find(symbol, aux + 1, strings) < 0
          and data[aux + 18:aux + 36] == struct.pack('<I14x', size), 'Invalid CodeView section symbol')
    header = bytearray(data[:headers])
    struct.pack_into('<II', header, 4, 0, offset)
    struct.pack_into('<I', header, debug + 16, 0)
    result = sha256(header)
    view = memoryview(data)
    for block in (view[headers:offset], view[compiler:end], view[section_end:table],
                  view[table:aux + 18], bytes(4), view[aux + 22:]):
        result.update(block)
    return result.hexdigest()


def build(assembler, directory, source, *, expected_sha256, reserve_bytes, object_budget, timeout=900,
          replay=False):
    """Build independently, comparing all bytes except the COFF time stamp."""
    assembler = Path(assembler).resolve(strict=True)
    directory = Path(directory)
    root = PAIR.ROOT.resolve(strict=True)
    check(directory.is_absolute() and directory.resolve() == directory
          and directory.parent.resolve(strict=True).is_relative_to(root)
          and not os.path.lexists(directory), 'Expected a new output directory under .boom')
    check(isinstance(source, bytes) and source and sha256(source).hexdigest() == expected_sha256,
          'Assembly source differs from projection')
    check(type(reserve_bytes) is type(object_budget) is int and reserve_bytes >= 0
          and object_budget > 0 and timeout > 0, 'Invalid resource budget')
    check(shutil.disk_usage(directory.parent).free >= reserve_bytes + object_budget,
          'Insufficient space for one object')
    tool = PAIR._digest(assembler)
    directory.mkdir()
    results, digests = [], []
    with tempfile.TemporaryDirectory(dir=directory, prefix='ml64-') as temporary:
        work = Path(temporary)
        check(work.resolve(strict=True) == work and work.parent == directory, 'Unexpected temporary path')
        obj = work / 'unit.obj'
        for stem in ('actual', 'canonical'):
            check(not os.path.lexists(obj) and PAIR._digest(assembler) == tool,
                  'Existing assembler output or changed tool')
            check(shutil.disk_usage(work).free >= reserve_bytes + object_budget, 'Object reserve exhausted')
            _run(assembler, source, obj, directory / (stem + '.log'), timeout)
            check(obj.resolve(strict=True) == obj and obj.is_file() and obj.stat().st_size <= object_budget,
                  'Unexpected assembler output')
            digests.append(PAIR._normalized(obj))
            raw = obj.read_bytes()
            check(sha256(raw).hexdigest() == PAIR._digest(obj), 'Object changed while reading')
            results.append(raw)
            # Release only this invocation's file before the next fresh /Fo.
            obj.unlink()
    first, second = results
    check(PAIR._digest(assembler) == tool and digests[0] == digests[1]
          and first[:4] == second[:4] and memoryview(first)[8:] == memoryview(second)[8:],
          'Independent assembly differs')
    extra = {}
    if replay:
        extra['replay_sha256'] = replay_digest(first, obj)
    return (first, second), dict(projected_sha256=expected_sha256, assembler_sha256=tool, **extra,
                                 source_bytes=len(source), object_bytes=len(first),
                                 normalized_sha256=digests[0], paired_sha256=digests[1],
                                 object_sha256=[sha256(x).hexdigest() for x in results])
