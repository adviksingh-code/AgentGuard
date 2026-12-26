import json, os, time, urllib.request
URL = os.getenv("AG_URL", "http://127.0.0.1:8000") + "/api/check"
KEY = os.getenv("AG_KEY") or input("Paste agent API key: ").strip()

def call(url, body=None):
    req = urllib.request.Request(url, json.dumps(body).encode() if body else None,
                                 {"content-type": "application/json", "x-api-key": KEY})
    return json.load(urllib.request.urlopen(req, timeout=60))

for resource in ["attendance", "salary", "external server"]:
    e = call(URL, {"resource": resource})
    d = e["decision"]
    print(resource, "->", d)
    while d == "Pending":
        time.sleep(2)
        d = call(f"{URL}/{e['id']}")["decision"]
    if d in ("Allowed", "Approved"):
        data = e.get("data") or call(f"{URL}/{e['id']}")["data"]
        print("   agent received:", data)
    else:
        print("   no data given")
