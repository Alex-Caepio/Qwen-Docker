import json, re, httpx
from pathlib import Path

def diagnose(home, url):
    if url.rstrip("/") != "http://127.0.0.1:8080":
        print("Диагностика поддерживает только локальный Caido на порту 8080.")
        return
    try:
        token = json.loads((Path(home)/".caido-mcp/token.json").read_text())["accessToken"]
    except (OSError, ValueError, KeyError):
        print("Токен недоступен. Проверьте том qwen-state и вход --caido-login.")
        return
    for label, query in [
        ("Проект", "{currentProject{project{__typename}}}"),
        ("История", "{requests(first:1){pageInfo{hasNextPage}}}"),
        ("Фильтр", '{requests(first:1,filter:{code:'+json.dumps('req.host.eq:"mcp-check.invalid"')+'}){pageInfo{hasNextPage}}}')
    ]:
        try:
            r = httpx.post(url.rstrip("/")+"/graphql", json={"query":query},
                headers={"Authorization":"Bearer "+token}, trust_env=False,timeout=15)
            if r.status_code != 200:
                print(label, "HTTP", r.status_code)
            obj = r.json()
            if obj.get("errors"):
                for e in obj["errors"]:
                    info = e.get("extensions",{}).get("CAIDO",{})
                    codes = [str(info.get(k,"")) for k in ("code","reason")]
                    print(label, " ".join(c for c in codes if re.fullmatch("[A-Z_0-9]{1,64}",c)) or "ошибка GraphQL без кода")
            elif label=="Проект" and not (obj["data"]["currentProject"] or {}).get("project"):
                print("Проект не выбран. Откройте тестовый проект в Caido.")
            elif obj.get("data"):
                print(label, "OK")
            else:
                print(label, "пустой ответ")
        except Exception as e:
            print(label, type(e).__name__)

if __name__ == "__main__":
    diagnose("/state/auth","http://127.0.0.1:8080")
