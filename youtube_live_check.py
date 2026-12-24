import json, time
from pathlib import Path
import noxis_youtube as y
info=y.inspect_video('https://youtu.be/jNQXAC9IVRw')
for mode in ['combined','video','audio']:
 fmt=next(f['id'] for f in reversed(info['formats']) if f['mode']==mode)
 job=y.start_job(info['url'],fmt)
 deadline=time.monotonic()+75
 while time.monotonic()<deadline:
  status=y.job_status(job)
  if status['state'] in {'done','error','cancelled'}:break
  time.sleep(.5)
 print(json.dumps({'mode':mode,**y.job_status(job)},ensure_ascii=True),flush=True)
