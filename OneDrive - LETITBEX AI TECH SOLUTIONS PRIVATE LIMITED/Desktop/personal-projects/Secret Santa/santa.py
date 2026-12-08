#!/usr/bin/env python3
"""Secret Santa: single-file AWS backend (DynamoDB + Lambda + API Gateway + SES).

  python santa.py deploy                  create/update everything, prints API_BASE
  python santa.py admin EMAIL PASSWORD    create/replace the admin login
  python santa.py load people.csv [--force]   load people and draw pairs
                                          CSV columns: name,email,type,gmail,wish
                                          type = Internal | External

Env: SENDER (SES-verified from-address), APP_URL (hosted app URL for password links),
AWS_REGION (default ap-south-1)
"""
import base64, csv, hashlib, io, json, os, random, secrets, sys, time, zipfile
import boto3

R = os.environ.get("AWS_REGION", "ap-south-1")
TABLE, FN, ROLE = "SecretSanta", "secret-santa-api", "secret-santa-lambda-role"

# ---------------------------------------------------------------- Lambda code
HANDLER = r'''
import os, json, time, hmac, hashlib, base64, secrets, boto3, html, random, re, urllib.parse

T = boto3.resource("dynamodb").Table(os.environ["TABLE"])
SES = boto3.client("ses")
KEY = os.environ["JWT_SECRET"].encode()
SENDER = os.environ["SENDER"]
APP_URL = os.environ.get("APP_URL", "").rstrip("/")

def b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def unb64(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def hpw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    return b64(salt) + "." + b64(hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200000))
def vpw(pw, h):
    if not h: return False
    return hmac.compare_digest(hpw(pw, unb64(h.split(".")[0])), h)
def mac(body): return b64(hmac.new(KEY, body.encode(), hashlib.sha256).digest())
def sign(email, role):
    body = b64(json.dumps({"e": email, "r": role, "x": int(time.time()) + 8 * 3600}).encode())
    return body + "." + mac(body)
def auth(event):
    try:
        body, sig = event["headers"]["authorization"].split(" ")[1].split(".")
        if not hmac.compare_digest(sig, mac(body)): return None
        d = json.loads(unb64(body))
        return d if d["x"] > time.time() else None
    except Exception:
        return None
def res(code, obj): return {"statusCode": code, "headers": {"Content-Type": "application/json"}, "body": json.dumps(obj)}
def get(email): return T.get_item(Key={"email": email.lower().strip()}).get("Item")

def handler(event, ctx):
    m, p = event["requestContext"]["http"]["method"], event["rawPath"]
    b = json.loads(event.get("body") or "{}")

    if m == "POST" and p == "/auth/request":
        u = get(b.get("email", ""))
        if u and u["role"] == "user" and b.get("type") == u.get("type"):
            if not APP_URL:
                return res(500, {"message": "Password setup email is not configured. Set APP_URL and redeploy."})
            token = secrets.token_urlsafe(32)
            link = APP_URL + ("&" if "?" in APP_URL else "?") + urllib.parse.urlencode(
                {"reset": token, "email": u["email"]})
            T.update_item(Key={"email": u["email"]},
                UpdateExpression="SET resetHash=:h, resetExp=:x, sent=:t",
                ExpressionAttributeValues={":h": hashlib.sha256(token.encode()).hexdigest(),
                                           ":x": int(time.time()) + 1800, ":t": True})
            SES.send_email(Source=SENDER, Destination={"ToAddresses": [u["email"]]},
                Message={"Subject": {"Data": "Set your Secret Santa password"},
                         "Body": {
                             "Text": {"Data": f"Hi {u['name']},\n\nSet or reset your password using this secure link:\n{link}\n\nThe link expires in 30 minutes and can only be used once.\n\nSecret Santa"},
                             "Html": {"Data": f'<p>Hi {html.escape(u["name"])},</p><p>Use the button below to set or reset your Secret Santa password. This secure link expires in 30 minutes and can only be used once.</p><p><a href="{html.escape(link, quote=True)}" style="display:inline-block;padding:12px 20px;background:#b3262e;color:white;text-decoration:none;border-radius:6px">Set password</a></p><p>If you did not request this, you can ignore this email.</p>'}
                         }})
        return res(200, {"message": "If your email and employee type match a registered participant, a password setup link has been sent."})

    if m == "POST" and p == "/auth/login":
        u = get(b.get("email", "")); pw = b.get("password", "")
        want = "admin" if b.get("role") == "admin" else "user"
        if not u or u["role"] != want: return res(401, {"message": "Wrong email or password."})
        if want == "user" and b.get("type") != u.get("type"):
            return res(401, {"message": "Choose the employee type registered for this email."})
        if vpw(pw, u.get("pwHash")):
            return res(200, {"token": sign(u["email"], u["role"]), "name": u["name"]})
        return res(401, {"message": "Wrong email or password. Request a password setup link if this is your first sign-in."})

    if m == "POST" and p == "/auth/reset":
        u = get(b.get("email", "")); np = b.get("newPassword", "")
        token = b.get("token", "")
        if (not u or u.get("role") != "user" or len(np) < 8 or not token
                or not u.get("resetHash") or int(u.get("resetExp", 0)) < time.time()
                or not hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), u["resetHash"])):
            return res(400, {"message": "Password setup link is invalid or expired, or the new password is under 8 characters."})
        T.update_item(Key={"email": u["email"]},
                      UpdateExpression="SET pwHash=:p REMOVE resetHash, resetExp",
                      ConditionExpression="resetHash=:h AND resetExp>:x",
                      ExpressionAttributeValues={":p": hpw(np), ":h": u["resetHash"], ":x": int(time.time())})
        return res(200, {"token": sign(u["email"], "user"), "name": u["name"]})

    a = auth(event)
    if not a: return res(401, {"message": "Please sign in again."})

    if m == "GET" and p == "/me/assignment":
        u = get(a["e"]); g = get(u["giftee"])
        return res(200, {"santaName": u["name"], "giftee": {"name": g["name"], "gmail": g.get("gmail") or g["email"],
                         "teams": g["email"], "wish": g.get("wish", "")}})

    if m == "GET" and p == "/admin/assignments":
        if a["r"] != "admin": return res(403, {"message": "Admins only."})
        items, kw = [], {}
        while True:
            r = T.scan(**kw); items += r["Items"]
            if "LastEvaluatedKey" not in r: break
            kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]
        idx = {i["email"]: i for i in items}
        rows = []
        for u in items:
            if u["role"] != "user": continue
            g = idx[u["giftee"]]
            rows.append({"santa": u["name"], "santaEmail": u["email"], "santaType": u["type"], "giftee": g["name"],
                         "gifteeEmail": g["email"], "gifteeGmail": g.get("gmail", ""), "gifteeType": g["type"],
                         "emailSent": bool(u.get("sent")), "passwordReset": bool(u.get("pwHash"))})
        return res(200, sorted(rows, key=lambda r: (r["santaType"], r["santa"])))

    if m == "POST" and p == "/admin/participants":
        if a["r"] != "admin": return res(403, {"message": "Admins only."})
        incoming = b.get("participants")
        if not isinstance(incoming, list) or not incoming or len(incoming) > 50:
            return res(400, {"message": "Upload between 1 and 50 employee rows at a time."})
        normalized, seen = [], set()
        for row in incoming:
            if not isinstance(row, dict):
                return res(400, {"message": "Each employee row must include Name, Email, and Type."})
            name = str(row.get("name", "")).strip()
            email = str(row.get("email", "")).strip().lower()
            kind = str(row.get("type", "")).strip().capitalize()
            gmail = str(row.get("gmail", "")).strip()
            wish = str(row.get("wish", "")).strip()
            if not name or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                return res(400, {"message": "Every row needs a name and a valid email address."})
            if kind not in ("Internal", "External"):
                return res(400, {"message": f"Type for {email} must be Internal or External."})
            if email in seen:
                return res(400, {"message": f"Duplicate email in upload: {email}."})
            seen.add(email)
            normalized.append({"email": email, "name": name, "type": kind, "role": "user",
                               "gmail": gmail, "wish": wish})

        items, kw = [], {}
        while True:
            result = T.scan(**kw)
            items += result["Items"]
            if "LastEvaluatedKey" not in result: break
            kw["ExclusiveStartKey"] = result["LastEvaluatedKey"]
        existing = {item["email"]: item for item in items if item.get("role") == "user"}
        duplicates = seen.intersection(existing)
        if duplicates:
            return res(409, {"message": "These employees are already loaded: " + ", ".join(sorted(duplicates))})

        incoming_by_type = {kind: [row for row in normalized if row["type"] == kind]
                            for kind in ("Internal", "External")}
        assignment_updates, new_assignments = {}, {}
        for kind, additions in incoming_by_type.items():
            members = [item for item in existing.values() if item.get("type") == kind]
            total = len(members) + len(additions)
            if total == 1:
                return res(400, {"message": f"{kind} needs at least 2 employees to make assignments."})
            if not additions:
                continue
            if len(members) < 2:
                group = members + additions
                shuffled = group[:]
                while True:
                    random.SystemRandom().shuffle(shuffled)
                    if all(person["email"] != giftee["email"]
                           for person, giftee in zip(group, shuffled)):
                        break
                for person, giftee in zip(group, shuffled):
                    if person["email"] in existing:
                        assignment_updates[person["email"]] = giftee["email"]
                    else:
                        new_assignments[person["email"]] = giftee["email"]
                continue
            current = {item["email"]: item.get("giftee") for item in members}
            member_emails = set(current)
            if any(not target or target not in member_emails or target == email
                   for email, target in current.items()):
                return res(409, {"message": f"Existing {kind} assignments are incomplete. Reload the employee list before importing."})
            previous_assignments = current.copy()
            for person in additions:
                santa_email = random.SystemRandom().choice(list(current))
                previous_giftee = current[santa_email]
                current[santa_email] = person["email"]
                current[person["email"]] = previous_giftee
            for email, giftee in previous_assignments.items():
                if current[email] != giftee:
                    assignment_updates[email] = current[email]
            for person in additions:
                new_assignments[person["email"]] = current[person["email"]]

        writes = []
        for email, giftee in assignment_updates.items():
            writes.append({"Update": {
                "TableName": os.environ["TABLE"],
                "Key": {"email": {"S": email}},
                "UpdateExpression": "SET giftee=:g",
                "ConditionExpression": "giftee=:old",
                "ExpressionAttributeValues": {
                    ":g": {"S": giftee}, ":old": {"S": existing[email]["giftee"]}
                }
            }})
        for person in normalized:
            person["giftee"] = new_assignments[person["email"]]
            item = {key: {"S": value} for key, value in person.items() if isinstance(value, str)}
            item["sent"] = {"BOOL": False}
            writes.append({"Put": {
                "TableName": os.environ["TABLE"],
                "Item": item,
                "ConditionExpression": "attribute_not_exists(email)"
            }})
        T.meta.client.transact_write_items(TransactItems=writes)
        return res(200, {"message": f"Imported {len(normalized)} employees. Existing assignments were preserved."})

    return res(404, {"message": "Not found."})
'''

# ---------------------------------------------------------------- helpers
def hpw(pw):  # same scheme as the Lambda
    salt = secrets.token_bytes(16)
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    return b64(salt) + "." + b64(hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200000))

def table():
    return boto3.resource("dynamodb", region_name=R).Table(TABLE)

# ---------------------------------------------------------------- deploy
def deploy():
    sender = os.environ["SENDER"]
    acct = boto3.client("sts").get_caller_identity()["Account"]
    db = boto3.client("dynamodb", region_name=R)
    iam = boto3.client("iam")
    lam = boto3.client("lambda", region_name=R)
    apig = boto3.client("apigatewayv2", region_name=R)

    try:
        db.create_table(TableName=TABLE, BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "email", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "email", "AttributeType": "S"}],
            SSESpecification={"Enabled": True, "SSEType": "KMS"})
        db.get_waiter("table_exists").wait(TableName=TABLE)
        try:
            db.update_continuous_backups(TableName=TABLE,
                PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True})
        except Exception as e:
            print("warning: could not enable point-in-time recovery:", e)
    except db.exceptions.ResourceInUseException:
        pass
    print("table ok")

    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    try:
        iam.create_role(RoleName=ROLE, AssumeRolePolicyDocument=json.dumps(trust))
        time.sleep(12)
    except iam.exceptions.EntityAlreadyExistsException:
        pass
    iam.attach_role_policy(RoleName=ROLE,
        PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
    iam.put_role_policy(RoleName=ROLE, PolicyName="app", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:Scan", "dynamodb:TransactWriteItems"],
             "Resource": f"arn:aws:dynamodb:{R}:{acct}:table/{TABLE}"},
            {"Effect": "Allow", "Action": "ses:SendEmail", "Resource": "*"}]}))
    role_arn = f"arn:aws:iam::{acct}:role/{ROLE}"
    print("role ok")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", HANDLER)
    code = buf.getvalue()
    try:
        old = lam.get_function_configuration(FunctionName=FN)
        secret, exists = old["Environment"]["Variables"]["JWT_SECRET"], True
    except lam.exceptions.ResourceNotFoundException:
        secret, exists = secrets.token_urlsafe(48), False
    env = {"Variables": {"TABLE": TABLE, "SENDER": sender, "JWT_SECRET": secret,
                         "APP_URL": os.environ.get("APP_URL", "").rstrip("/")}}
    if exists:
        lam.update_function_code(FunctionName=FN, ZipFile=code)
        lam.get_waiter("function_updated").wait(FunctionName=FN)
        lam.update_function_configuration(FunctionName=FN, Environment=env)
    else:
        lam.create_function(FunctionName=FN, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                            Code={"ZipFile": code}, Timeout=15, Environment=env)
        lam.get_waiter("function_active_v2").wait(FunctionName=FN)
    fn_arn = lam.get_function_configuration(FunctionName=FN)["FunctionArn"]
    print("lambda ok")

    api = next((a for a in apig.get_apis()["Items"] if a["Name"] == FN), None)
    if not api:
        api = apig.create_api(Name=FN, ProtocolType="HTTP", Target=fn_arn, CorsConfiguration={
            "AllowOrigins": ["*"], "AllowMethods": ["GET", "POST", "OPTIONS"],
            "AllowHeaders": ["content-type", "authorization"]})
        lam.add_permission(FunctionName=FN, StatementId="apigw", Action="lambda:InvokeFunction",
            Principal="apigateway.amazonaws.com",
            SourceArn=f"arn:aws:execute-api:{R}:{acct}:{api['ApiId']}/*/*")
        try:
            apig.update_stage(ApiId=api["ApiId"], StageName="$default",
                DefaultRouteSettings={"ThrottlingBurstLimit": 20, "ThrottlingRateLimit": 10})
        except Exception as e:
            print("warning: could not set throttling:", e)
    print("\nAPI_BASE =", api["ApiEndpoint"])
    print("API_ID   =", api["ApiId"], "(use it to lock CORS to your site later)")

# ---------------------------------------------------------------- data
def admin(email, pw):
    table().put_item(Item={"email": email.lower().strip(), "name": "Admin", "role": "admin", "pwHash": hpw(pw)})
    print("admin saved:", email)

def load(path, force=False):
    t = table()
    if not force and any(i["role"] == "user" for i in t.scan()["Items"]):
        sys.exit("Participants already loaded. Re-loading resets passwords and re-draws pairs. Use --force to continue.")
    rows = list(csv.DictReader(open(path, encoding="utf-8-sig")))
    for r in rows:
        r["email"], r["type"] = r["email"].strip().lower(), r["type"].strip().capitalize()
        if r["type"] not in ("Internal", "External"):
            sys.exit(f"Bad type for {r['email']}: use Internal or External")
    for kind in ("Internal", "External"):
        g = [r for r in rows if r["type"] == kind]
        if len(g) < 2:
            if g: sys.exit(f"{kind} needs at least 2 people")
            continue
        while True:  # nobody draws themselves
            s = g[:]; random.SystemRandom().shuffle(s)
            if all(a is not b for a, b in zip(g, s)): break
        for a, b in zip(g, s): a["giftee"] = b["email"]
    with t.batch_writer() as w:
        for r in rows:
            w.put_item(Item={"email": r["email"], "name": r["name"].strip(), "type": r["type"], "role": "user",
                             "gmail": (r.get("gmail") or "").strip(), "wish": (r.get("wish") or "").strip(),
                             "giftee": r["giftee"], "sent": False})
    print(f"loaded {len(rows)} people (pairs drawn separately for Internal and External)")

if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["deploy"]: deploy()
    elif a[:1] == ["admin"] and len(a) == 3: admin(a[1], a[2])
    elif a[:1] == ["load"] and len(a) >= 2: load(a[1], "--force" in a)
    else: print(__doc__)
