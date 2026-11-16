#!/usr/bin/env python3
"""Compare offline recovery with independent lab-only /proc observations."""
import collections
import hashlib
import json
import pathlib
import sqlite3
import subprocess
import sys

root = pathlib.Path(sys.argv[1] if len(sys.argv)>1 else 'outputs/isolation-host-access-lab').resolve()
binary = pathlib.Path(sys.argv[2] if len(sys.argv)>2 else 'target/debug/rrudrok').resolve()
current = root / (sys.argv[3] if len(sys.argv)>3 else 'analysis-current')
def query(view, *extra):
    return json.loads(subprocess.check_output([str(binary),'show',view,'--out',str(current),'--all','--json',*extra]))
sharing=query('share-host')
access=query('host-access')
before=json.loads((root/'oracle-before.json').read_text())
after=json.loads((root/'oracle-after.json').read_text())
old={t['tid']:t for t in before['tasks']}
new={t['tid']:t for t in after['tasks']}
checks=collections.Counter()
nskeys={'mount':'mnt','network':'net','pid':'pid','user':'user','ipc':'ipc','uts':'uts'}
for task in sharing['tasks']:
    tid=task['host_tid']; assert tid in old and tid in new, ('task not in stable oracle',tid)
    oracle=old[tid]; assert oracle['pod_uid']==task['pod_uid']
    for comparison in task['comparisons']:
        kind=comparison['namespace']; key=nskeys[kind]
        expected=oracle['namespaces'][key]; assert expected==new[tid]['namespaces'][key]
        actual=task['namespaces'][kind]; assert actual['state']=='observed', (tid,kind,actual)
        assert actual['value']['inum']==int(expected.split('[')[1][:-1]), (tid,kind,actual,expected)
        assert comparison['state']==('host_shared' if expected==before['host'][key] else 'distinct'), (tid,comparison,expected)
        checks['namespace_comparisons']+=1
    status=dict(line.split(':',1) for line in oracle['status'].splitlines() if ':' in line)
    cred=task['credentials']
    assert cred['euid']['value']==int(status['Uid'].split()[1]), (tid,cred['euid'],status['Uid'])
    assert cred['capabilities']['effective']['value']==int(status['CapEff'].strip(),16)
    assert cred['seccomp_mode']['value']==int(status['Seccomp'])
    assert cred['no_new_privs']['value']==bool(int(status['NoNewPrivs']))
    assert cred['euid']['evidence'] and task['namespaces']['pid']['evidence']
    checks['credential_comparisons']+=4
    inspected=json.loads(subprocess.check_output([str(binary),'inspect',task['id'],'--out',str(current),'--json']))
    assert inspected['task_address']==task['task_address']
    checks['task_inspects']+=1
user=next(t for t in sharing['tasks'] if t['pod_name']=='userns' and t['comm']=='python3')
assert user['credentials']['euid']['value']!=0
assert user['credentials']['namespace_ids']['euid']['value']==0
restricted=next(t for t in sharing['tasks'] if t['pod_name']=='restricted' and t['comm']=='python3')
assert restricted['credentials']['capabilities']['effective']['value']==0
assert restricted['credentials']['seccomp_mode']['value']==2
assert restricted['credentials']['no_new_privs']['value'] is True
probe_tasks=[t for t in sharing['tasks'] if t['pod_name']=='probe' and t['comm']=='python3']
probe_ids={t['id'] for t in probe_tasks}; assert len(probe_ids)==2
records=[a for a in access['accesses'] if a['task_id'] in probe_ids]
def at(path,fd=None):
    return [a for a in records if a['container_path']['value']==path and (fd is None or a['fd']==fd)]
for path,fd,mode in [('/lab-ro/config',3,'read'),('/lab-rw/data',4,'write'),('/lab-rw/data',5,'path_only'),('/lab-ro/submount/data',8,'write')]:
    found=at(path,fd);assert len(found)==2,(path,fd,len(found))
    for a in found:
        expected='/var/lib/rrudrok-lab/data/'+ ('config' if fd==3 else 'submount/data' if fd==8 else 'data')
        assert expected in a['host_paths'],(path,a['host_paths'])
        assert 'fd_access_mode:'+mode in a['facts']
        assert a['path']['evidence'] and a['fd_flags']['evidence']
        assert 'completed_io_not_observed' in a['reasons']
        if fd==3:assert a['mount_flags']['value']&0x40
        if fd==8:assert not a['mount_flags']['value']&0x40
        checks['fd_mapping_checks']+=1
handles=[a for a in records if a['fd']==6]
assert len(handles)==2 and all(a['resource_kind']=='namespace_handle' for a in handles)
assert all(a['namespace_kind']['value']=='mount' and a['namespace_target']['state']=='observed' for a in handles)
assert all('setns_not_observed' in a['reasons'] for a in handles)
assert all(a['namespace_target']['evidence'] for a in handles)
assert any(a['fd'] is None and a['container_path']['value']=='/lab-ro' and a['mount_flags']['value']&0x40 for a in records)
linked=[a for a in records if a['control_connection_ids']]
assert linked, 'No exact control socket joins'
assert all(a['socket_attachment']['evidence'] for a in linked)
control=query('control-sockets','--pod','rrudrok-isolation/probe','--detail')
complete=[c for c in control['calls'] if c['status']=='complete']
assert len(complete)==5
assert sorted(c['exit_code'] for c in complete if c['method'].endswith('/ExecSync'))==[0,7]
assert all(c['grpc_status']==0 for c in complete)
assert next(c for c in complete if c['method'].endswith('/Exec'))['response_semantics']=='streaming_endpoint_prepared'
ids={c['id'] for c in control['connections']}
assert all(set(a['control_connection_ids'])<=ids for a in linked)
for a in records:
    assert not any(f in a['facts'] for f in ['write_completed','setns_completed','escaped','proven_sender'])
for view in ['share-host','host-access']:
    empty=query(view,'--pid','999999')
    assert empty['feature_status']=='partial' and 'no_matching_retained_task' in empty['reasons']
    assert empty['total_matched']==0
missing=query('share-host','--pod','not-a-real-pod')
assert missing['feature_status']=='partial' and 'not_in_retained_inventory' in missing['reasons']
comparison={}
a=sqlite3.connect(root/'analysis-baseline/analysis.db');b=sqlite3.connect(current/'analysis.db')
for table in ['processes','kernel_fds','kernel_sockets','horizontal_relations','cross_layer_chains']:
    if not a.execute('SELECT 1 FROM sqlite_master WHERE name=?',(table,)).fetchone():continue
    columns=[r[1] for r in a.execute(f'PRAGMA table_info({table})') if r[1] not in ['id','json_pointer']]
    sql='SELECT '+','.join(columns)+' FROM '+table
    previous=collections.Counter(a.execute(sql));present=collections.Counter(b.execute(sql))
    assert previous==present,(table,list((previous-present).items())[:2],list((present-previous).items())[:2])
    comparison[table]=sum(previous.values())
report={'analysis_directory':str(current),'pods':len(before['pods']['items']),'tasks':len(sharing['tasks']),'checks':dict(checks),'host_access_records':access['total_matched'],'probe_shared_fd_holders':len(probe_ids),'linked_control_fds':len(linked),'controlled_cri_calls':len(complete),'userns_kernel_euid':user['credentials']['euid']['value'],'userns_internal_euid':0,'baseline_equal_tables':comparison,'feature_status':sharing['feature_status'],'access_status':access['feature_status'],'oracle_is_analyzer_input':False}
(root/'verification.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
