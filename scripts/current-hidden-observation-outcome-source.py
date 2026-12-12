"""Recognize a narrow natural capture miss without accepting other failures.

This is build-time outcome accounting. No Classfile, Class admission, method
execution, or game completion follows from a missing requested capture.
"""
from pathlib import Path
import re

GUARD=';watch.run();assert watch.exited and not watch.timed_out and watch.captured is not None'

def require(value,message):
    if not value:raise ValueError(message)

def capture_guard_line(source):
    rows=[index for index,line in enumerate(source.splitlines(),1) if GUARD in line]
    require(len(rows)==1,'Exactly one unchanged final capture guard required')
    line=source.splitlines()[rows[0]-1]
    require(line.startswith("P.save(out/'plan.json',plan);watch=PostStore(") and line.endswith(GUARD),
            'Complete original post-store run and final guard required')
    return rows[0]

def natural_miss(*,worker,source,stderr,worker_exit,execution,owner,expected_exit,expected_executable_digest,capture_outputs_present):
    """Accept only the exact final guard after a clean, owned natural exit."""
    require(worker_exit==1 and not capture_outputs_present,'A failed capture with no claimed output is required')
    line=capture_guard_line(source)
    frames=re.findall(r'^  File "([^"\r\n]+)", line (\d+), in ([^\r\n]+)$',stderr,re.M)
    require(frames and Path(frames[-1][0])==Path(worker) and int(frames[-1][1])==line and frames[-1][2]=='<module>',
            'The final failing frame must be the exact original capture guard')
    require(stderr.rstrip().splitlines()[-1]=='AssertionError','No other exception may be classified as a capture miss')
    require(type(owner.get('pid'))is int and owner['pid']>0 and execution.get('owned_pid')==owner['pid'],
            'The native execution must belong to the captured owned process')
    require(owner.get('created_by_this_tool')is True and owner.get('debug_only_this_process')is True,
            'Only a process created and debugged by this worker is admitted')
    require(owner['executable']['digest']==expected_executable_digest,'The native executable must be the actual selected image')
    require(owner.get('target_kind')==execution.get('requested_target_kind')==20,'Exact original HCD capture target required')
    require(execution.get('exit_event_seen')is True and execution.get('timed_out')is False and execution.get('error')is None,
            'Natural completion without debugger error or timeout required')
    require(type(expected_exit)is int and expected_exit in (0,70) and execution.get('exit_code')==expected_exit,
            'The native exit must match the verified actual parent entry')
    require(execution.get('first_target_kind_captured')is False and execution.get('first_target_kind_persisted')is False and execution.get('actual_target_kind')is None,
            'No target capture or inferred Classfile may be present')
    require(execution.get('code_or_data_written')is False and execution.get('Context_kind_or_Java_fields_written')is False and
            execution.get('only_debug_register_state_changed')is True and execution.get('no_software_breakpoints')is True and execution.get('warnings')==[],
            'The original read-only observation and clean handle outcome must be retained')
    return dict(verified=True,kind='natural_exit_without_requested_capture',capture_worker_exit=worker_exit,native_exit=execution['exit_code'],
                PID=owner['pid'],capture_guard_line=line,no_Classfile_or_source_qualification_inferred=True,
                no_method_execution_or_game_completion_inferred=True,underlying_cause_proven=False)
