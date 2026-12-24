import sys, traceback
import main
stdout, stderr = sys.stdout, sys.stderr
try:
 sys.stdout=sys.stderr=None
 result=main._build_self_test()
except Exception:
 error=traceback.format_exc()
else:
 error='PASS'
finally:
 sys.stdout,sys.stderr=stdout,stderr
print(error)
