import os,sys,tempfile
sys.path.insert(0,os.path.join(os.path.dirname(__file__),".."))
from engine import VirtualDisk,Partition,auto_extend_plan
MB=1024*1024
def make(d):
    return VirtualDisk(os.path.join(d,"disk.img"),128).create([
        Partition("C",1*MB,40*MB,used=25*MB),
        Partition("Recovery",41*MB,5*MB,used=2*MB),
        Partition("D",46*MB,80*MB,used=40*MB)])
with tempfile.TemporaryDirectory() as d:
    vd=make(d); h0={p.name:vd.payload_hash(p) for p in vd.parts}
    # AOMEI-style: shrink D left (move D right 50MB + resize), move Recovery, extend C
    vd.resize("D",60*MB); vd.move("D",66*MB)
    vd.move("Recovery",61*MB); vd.resize("C",60*MB)
    assert all(vd.payload_hash(p)==h0[p.name] for p in vd.parts), "payload changed"
    print("move/resize/extend OK", vd.check())
    vd.split("D",50*MB,"E"); vd.merge("D","E"); print("split/merge OK")
    vd.clone_to(os.path.join(d,"clone.img")); print("clone OK")
    plan=auto_extend_plan([p.to_dict() for p in vd.parts],"C","D",20*MB)
    assert [o["op"] for o in plan]==["shrink_left","move_right","extend_right"], plan
    print("auto-extend plan OK",plan)
print("ALL PASS")
