import gdb
def _detach_all(event):
    for inf in gdb.inferiors():
        if inf.pid:
            gdb.execute(f"inferior {inf.num}", to_string=True)
            gdb.execute("detach", to_string=True)
gdb.events.gdb_exiting.connect(_detach_all)
