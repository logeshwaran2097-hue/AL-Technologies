"""AL trusted-main release validation; no real FCM fanout is implemented."""
import hashlib
import json
import os
import pathlib
import re
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request

REPO = "logeshwaran2097-hue/AL-Technologies"
REPO_ID = "1512054559"
PROJECT = "al-technologies-project"
# Exact independently verified provider and dedicated service account.
PROVIDER = "projects/638879004398/locations/global/workloadIdentityPools/al-public-release-alerts/providers/github-al-release-main"
SERVICE_ACCOUNT = "al-fcm-release-sender@al-technologies-project.iam.gserviceaccount.com"
CONFIG = {
    "customer": ("in.altechnologies.app", "AL-Technologies-Customer.apk",
        "7b886574259fb61c4ee9ea9d7df7769ce39b60ce065b461ac1f90f3349a7d0c6",
        "al_public_release_customer_v1", "al_technologies_updates", "customer"),
    "admin": ("in.altechnologies.admin", "AL-Technologies-Admin.apk",
        "8bbbd464a747fedcba15434cbd0483167367429d1c0fa1fd45d71b1d9b78c605",
        "al_public_release_admin_v1", "al_admin_updates", "staff"),
}
VER = re.compile(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})")
HASH = re.compile(r"[a-f0-9]{64}")
CDN = re.compile(r"/github-production-release-asset(?:-2e65be)?/1512054559/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
FIELDS = {"packageName","versionName","versionCode","size","sha256","apkUrl"}
MAX_APK = 150*1024*1024

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def exact_json(data):
    def unique(pairs):
        result = {}
        for k,v in pairs:
            require(k not in result, "duplicate JSON field")
            result[k] = v
        return result
    return json.loads(data, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON constant")))

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

def req(url, data=None, headers=None):
    return OPENER.open(urllib.request.Request(url,data=data,headers=headers or {"User-Agent":"AL-release-verifier/1"}),timeout=20)

def limited_json(url, limit, data=None, headers=None):
    with req(url,data,headers) as r:
        require(r.status == 200, "unexpected JSON endpoint status")
        raw = r.read(limit+1)
        require(len(raw)<=limit, "oversized JSON response")
        return exact_json(raw)

def selected_inputs(audience, version, code, sha):
    require(audience in CONFIG, "invalid audience")
    require(isinstance(version,str) and VER.fullmatch(version), "invalid expected version")
    require(isinstance(code,str) and re.fullmatch(r"[1-9][0-9]{0,9}",code) and int(code)<=2147483647, "invalid expected code")
    require(isinstance(sha,str) and HASH.fullmatch(sha), "invalid expected digest")
    return version,int(code),sha

def release_url(audience,version):
    return "https://github.com/"+REPO+"/releases/download/"+audience+"-v"+version+"/"+CONFIG[audience][1]

def manifest_valid(audience,m,expected=None):
    require(type(m) is dict and set(m)==FIELDS, "invalid manifest fields")
    require(m["packageName"]==CONFIG[audience][0], "wrong package")
    require(type(m["versionName"]) is str and VER.fullmatch(m["versionName"]), "invalid version")
    require(type(m["versionCode"]) is int and 1<=m["versionCode"]<=2147483647, "invalid versionCode")
    require(type(m["size"]) is int and 1<=m["size"]<=MAX_APK, "invalid APK size")
    require(type(m["sha256"]) is str and HASH.fullmatch(m["sha256"]), "invalid manifest digest")
    require(m["apkUrl"]==release_url(audience,m["versionName"]), "unauthorized APK URL")
    if expected:
        require((m["versionName"],m["versionCode"],m["sha256"])==expected, "selected live release does not match operator input")
    return m

def release_meta_valid(audience,m,release):
    tag=audience+"-v"+m["versionName"]
    require(release["tag_name"]==tag and release["draft"] is False and release["prerelease"] is False, "not official stable release")
    assets=release["assets"]
    require(type(assets) is list and len(assets)==1, "official release must contain one APK")
    a=assets[0]
    require(a["name"]==CONFIG[audience][1] and a["state"]=="uploaded" and a["size"]==m["size"] and a["browser_download_url"]==m["apkUrl"], "unexpected release asset metadata")
    require(a["digest"]=="sha256:"+m["sha256"], "GitHub release digest mismatch")

def cdn_valid(url,prev=None):
    require(type(url) is str and len(url)<=10000 and not any(ord(c)<33 or ord(c)>126 for c in url), "invalid CDN redirect")
    u=urllib.parse.urlsplit(url)
    require(u.scheme=="https" and u.netloc=="release-assets.githubusercontent.com" and not u.fragment and CDN.fullmatch(u.path) and 0<len(u.query)<=8192, "unauthorized CDN")
    if prev:
        require(urllib.parse.urlsplit(prev).path==u.path, "CDN asset changed")

def download(m,path):
    url=m["apkUrl"]
    prev=None
    for attempt in range(4):
        try:
            with req(url) as r:
                require(r.status==200,"unexpected APK status")
                require(prev is not None,"APK was not served by allowed CDN")
                digest=hashlib.sha256(); total=0
                with path.open("wb") as w:
                    while chunk:=r.read(1024*1024):
                        total+=len(chunk)
                        require(total<=m["size"],"APK bigger than manifest")
                        digest.update(chunk);w.write(chunk)
                require(total==m["size"] and digest.hexdigest()==m["sha256"],"APK digest/size mismatch")
                return
        except urllib.error.HTTPError as e:
            require(e.code in (301,302,303,307,308) and attempt<3,"APK request failed")
            location=e.headers.get("Location")
            cdn_valid(location,prev)
            prev=url=location
            e.close()
    raise ValueError("APK redirect limit")

def android_tools():
    root=pathlib.Path(os.environ["ANDROID_HOME"])/"build-tools"
    for v in sorted(root.iterdir(),reverse=True):
        if (v/"apksigner").is_file() and (v/"aapt2").is_file():
            return v
    raise ValueError("Android build tools missing")

def verify_apk(audience,m,path,tools):
    signer=subprocess.run([str(tools/"apksigner"),"verify","--verbose","--print-certs",str(path)],capture_output=True,text=True,timeout=90,check=True).stdout.lower()
    require(re.findall(r"certificate sha-256 digest:\s*([a-f0-9]{64})",signer)==[CONFIG[audience][2]],"original single signer mismatch")
    require("number of signers: 1" in signer and "verified using v2 scheme (apk signature scheme v2): true" in signer,"invalid APK signing scheme")
    badging=subprocess.run([str(tools/"aapt2"),"dump","badging",str(path)],capture_output=True,text=True,timeout=90,check=True).stdout
    p=re.findall(r"^package: name='([^']+)' versionCode='([^']+)' versionName='([^']+)'",badging,re.M)
    require(p==[(CONFIG[audience][0],str(m["versionCode"]),m["versionName"])],"APK package/version mismatch")

def payload(audience):
    p=CONFIG[audience]
    return {"validate_only":True,"message":{"topic":p[3],"notification":{"title":"New AL Technologies update","body":"Open the app to check for the official update."},"data":{"audience":p[5],"screen":"public_update","kind":"official_release"},"android":{"priority":"normal","ttl":"86400s","notification":{"channel_id":p[4],"tag":"official_release"}}}}

def short_lived_access():
    require(PROVIDER=="projects/638879004398/locations/global/workloadIdentityPools/al-public-release-alerts/providers/github-al-release-main","unexpected WIF provider")
    require(SERVICE_ACCOUNT=="al-fcm-release-sender@al-technologies-project.iam.gserviceaccount.com","unexpected dedicated service account")
    audience="//iam.googleapis.com/"+PROVIDER
    jwt_url=os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
    u=urllib.parse.urlsplit(jwt_url)
    require(u.scheme=="https" and u.hostname and u.hostname.endswith(".actions.githubusercontent.com") and u.netloc==u.hostname and not u.fragment,"unexpected GitHub OIDC URL")
    jwt_url+=("&" if u.query else "?")+urllib.parse.urlencode({"audience":"https://iam.googleapis.com/"+PROVIDER})
    jwt=limited_json(jwt_url,32768,headers={"Authorization":"Bearer "+os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})["value"]
    data=urllib.parse.urlencode({"audience":audience,"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange","requested_token_type":"urn:ietf:params:oauth:token-type:access_token","scope":"https://www.googleapis.com/auth/cloud-platform","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","subject_token":jwt}).encode()
    federated=limited_json("https://sts.googleapis.com/v1/token",32768,data,{"Content-Type":"application/x-www-form-urlencoded"})["access_token"]
    data=json.dumps({"scope":["https://www.googleapis.com/auth/firebase.messaging"],"lifetime":"300s"}).encode()
    return limited_json("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"+SERVICE_ACCOUNT+":generateAccessToken",32768,data,{"Authorization":"Bearer "+federated,"Content-Type":"application/json"})["accessToken"]

def main():
    env=os.environ
    require(env.get("GITHUB_REPOSITORY")==REPO and env.get("GITHUB_REPOSITORY_ID")==REPO_ID and env.get("GITHUB_REF")=="refs/heads/main" and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and env.get("GITHUB_WORKFLOW_REF")==REPO+"/.github/workflows/al-public-release-alert.yml@refs/heads/main","outside trusted main dispatch")
    require(env.get("AL_DRY_RUN")=="true","actual send is disabled")
    require(PROVIDER=="projects/638879004398/locations/global/workloadIdentityPools/al-public-release-alerts/providers/github-al-release-main" and SERVICE_ACCOUNT=="al-fcm-release-sender@al-technologies-project.iam.gserviceaccount.com","unexpected sender configuration")
    audience=env["AL_AUDIENCE"]
    expected=selected_inputs(audience,env["AL_VERSION"],env["AL_CODE"],env["AL_SHA256"])
    with tempfile.TemporaryDirectory() as d:
        tools=android_tools()
        for app in CONFIG:
            m=manifest_valid(app,limited_json("https://altechnologies.online/downloads/"+app+"-update.json",32768),expected if app==audience else None)
            release=limited_json("https://api.github.com/repos/"+REPO+"/releases/tags/"+app+"-v"+m["versionName"],262144)
            release_meta_valid(app,m,release)
            path=pathlib.Path(d)/(app+".apk")
            download(m,path)
            verify_apk(app,m,path,tools)
            print("Verified official "+app+" signed release")
    token=short_lived_access()
    result=limited_json("https://fcm.googleapis.com/v1/projects/"+PROJECT+"/messages:send",32768,json.dumps(payload(audience)).encode(),{"Authorization":"Bearer "+token,"Content-Type":"application/json"})
    require(type(result.get("name")) is str and result["name"].startswith("projects/"+PROJECT+"/messages/"),"unexpected FCM response")
    print("FCM request validated only; no delivery occurred")

if __name__=="__main__":
    try:
        main()
    except Exception:
        # Never print auth response, signed CDN URL, tokens or provider-response contents.
        raise SystemExit("AL release validation failed closed (no actual send).")
