#!/usr/bin/env python3
"""Verify a fresh capture against fixture oracle, and common baseline tables."""
import collections,hashlib,json,pathlib,sqlite3,subprocess,sys
root=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else 'outputs/control-socket-lab').resolve()
binary=pathlib.Path(sys.argv[2] if len(sys.argv)>2 else 'target/debug/rrudrok').resolve()
current=root/(sys.argv[3] if len(sys.argv)>3 else 'analysis-verified')
def query(pod):return json.loads(subprocess.check_output([str(binary),'show','control-sockets','-o',str(current),'--pod',pod,'--detail','--all','--json']))
v=query('rrudrok-control/client');oracle=json.loads((root/'scenario/oracle.json').read_text());complete=[c for c in v['calls'] if c['status']=='complete']
assert len(complete)==len(oracle['cases'])==5
assert collections.Counter(c['method'].split('/')[-1] for c in complete)==collections.Counter(c['method'] for c in oracle['cases'])
assert sorted(c['exit_code'] for c in complete if c['method'].endswith('/ExecSync'))==[0,7]
assert all(c['grpc_status']==0 for c in complete)
assert all(c['cross_pod_target'] for c in complete if c['target_container_id'])
worker_uid=next(p['metadata']['uid'] for p in json.loads((root/'pod-identities.json').read_text())['items'] if p['metadata']['name']=='worker')
assert all(c['target_pod']==worker_uid for c in complete if c['target_container_id'])
assert next(c for c in complete if c['method'].endswith('/Exec'))['response_semantics']=='streaming_endpoint_prepared'
assert not query('rrudrok-control/decoy')['connections']
assert any(c['method'] is None and c['status']=='partial' for c in v['calls'])
all_control=json.loads(subprocess.check_output([str(binary),'show','control-sockets','-o',str(current),'--detail','--all','--json']))
assert all_control['feature_status']=='available' and not all_control['reasons']
host_holders={(h['host_pid'],h['comm']) for c in all_control['connections'] for h in c['holders'] if not h['pod_uid']}
assert any(comm=='containerd' for _,comm in host_holders) and any(comm=='k3s-server' for _,comm in host_holders)
assert all('sender_ambiguous' in c['reasons'] for c in v['connections'])
assert any(e['name']['kind']=='abstract' and 255 in e['name']['bytes'] and e['name']['bytes'].count(0)==2 for c in v['connections'] for e in c['endpoints'])
for c in complete:
 assert len(next(k for k in v['connections'] if k['id']==c['connection_id'])['holders'])==4
 inspected=json.loads(subprocess.check_output([str(binary),'inspect',c['id'],'-o',str(current)]));assert inspected['request']==c['request']
for e in all_control['evidence']:
 for span in e['spans']:
  blob=span.get('blob')
  if blob:
   with (current/blob['file']).open('rb') as f:f.seek(blob['offset']);data=f.read(blob['length'])
   assert len(data)==blob['length'] and hashlib.sha256(data).hexdigest()==blob['sha256']
a=sqlite3.connect(root/'analysis-baseline/analysis.db');b=sqlite3.connect(current/'analysis.db');comparison={}
for table in ['processes','kernel_fds','kernel_sockets','horizontal_relations','cross_layer_chains']:
 if not a.execute("SELECT 1 FROM sqlite_master WHERE name=?",(table,)).fetchone():continue
 columns=[r[1] for r in a.execute(f'PRAGMA table_info({table})') if r[1] not in ['id','json_pointer']]
 sql='SELECT '+','.join(columns)+' FROM '+table
 old=collections.Counter(a.execute(sql));new=collections.Counter(b.execute(sql));assert old==new,(table,list((old-new).items())[:2],list((new-old).items())[:2]);comparison[table]=sum(old.values())
report={'analysis_directory':str(current),'feature_status':all_control['feature_status'],'controlled_replay_calls':len(complete),'natural_unresolved_calls':len(v['calls'])-len(complete),'decoy_connections':0,'host_daemon_holders_preserved':True,'shared_fd_holders_preserved':True,'abstract_name_preserved':True,'blob_hashes_verified':True,'baseline_equal_tables':comparison}
(root/'verification.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
