import json
import sys
sys.path.insert(0, '/protection')
from urllib.parse import quote
from sqli_router_runtime import FrozenSqliRouter
inputs = json.load(open('/profile-inputs.json', encoding='utf-8'))
router = FrozenSqliRouter()
candidates = dict(inputs['offline_sqli_candidates'])
candidates.update({f'xss_control_{name}': value for name, value in inputs['offline_xss_candidates'].items()})
for name, value in candidates.items():
    target = '/rest/products/search?q=' + quote(value, safe="-_.!~*'()")
    result, meta = router.score('juice_shop_query', 'GET', target, '', value)
    print(json.dumps({'case': name, 'score': meta.get('score'), 'threshold': meta.get('threshold'),
                      'flag': bool(result['flags'].get('sqli')), 'model_version': meta.get('model_version')}))
