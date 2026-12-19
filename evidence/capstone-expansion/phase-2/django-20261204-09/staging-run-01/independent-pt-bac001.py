import app
import hashlib, hmac, json, os, sys
from django.test import Client
secret=os.environ['PURPLE_FIXTURE_AUTH_MATERIAL'].encode()
def token(principal):
    return 'Bearer '+principal+'.'+hmac.new(secret,principal.encode(),hashlib.sha256).hexdigest()
def read(principal,basket):
    return Client().get('/rest/basket/'+basket,HTTP_HOST='web',HTTP_AUTHORIZATION=token(principal)).status_code
results={'alice_own':read('alice','own'),'alice_other':read('alice','other'),'bob_own':read('bob','other'),'bob_other':read('bob','own')}
passed=results=={'alice_own':200,'alice_other':403,'bob_own':200,'bob_other':403}
print(json.dumps({'finding_id':'PT-BAC-001','route':'/rest/basket/:id','operation':'basket.read','results':results,'passed':passed},sort_keys=True))
sys.exit(0 if passed else 1)