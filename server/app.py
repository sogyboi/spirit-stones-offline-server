# Minimal Spirit Stones offline server
# Run: pip install flask && python app.py
# Point the APK's HttpRequest::Address::_ip to 127.0.0.1

from flask import Flask, jsonify

app = Flask(__name__)

# ── Minimal payload to reach SceneTuto ──
MINIMAL_USER_INFO = {
    "userInfo": {
        "nickname": "Offline",
        "accountCode": "00000000",
        "level": 1, "exp": 0,
        "gold": 99999, "gem": 999,
        "stamina": 30, "maxStamina": 30,
        "battlePoint": 5, "maxBattlePoint": 5,
        "battleCoin": 0, "maxBattleCoin": 99,
        "friendPoint": 0, "guildPoint": 0,
        "devilPoint": 0, "medalPoint": 0, "raidPoint": 0,
        "winCount": 0, "loseCount": 0, "continueCount": 0,
        "maxCombo": 0, "maxDamage": 0,
        "guildId": 0, "guildName": "",
        "guildLevel": 0, "guildMemberCount": 0, "guildEmblem": 0,
        "rankBattle": 0, "rankRaid": 0, "rankGuild": 0,
        "cardBookCount": 0, "maxCardCount": 50, "emblemCount": 0,
        "createTime": 0
    },
    "startTime": "2026-01-01",
    "maxLevel": 100,
    "resourceVersion": 1
}


# ── Login ──
@app.route("/tmxhswmm11/tmxhsaccount/account_login", methods=["POST"])
def account_login():
    return jsonify({
        "loginInfo": {"loginKey": "offline-key-000"},
        **MINIMAL_USER_INFO
    })


# ── Title screen chain (4 calls) ──
@app.route("/tmxhswmm11/tmxhsitem/item_getlist", methods=["POST"])
def item_getlist():
    return jsonify({"itemList": {"maxCount": 0}})

@app.route("/tmxhswmm11/tmxhsaccount/getUserInfos", methods=["POST"])
def get_user_infos():
    return jsonify(MINIMAL_USER_INFO)

@app.route("/tmxhswmm11/tmxhsresource/resource_update", methods=["POST"])
def resource_update():
    return ""

@app.route("/tmxhswmm11/tmxhsaccount/setPushToken", methods=["POST"])
def set_push_token():
    return ""


# ── Catch-all ──
@app.route("/tmxhswmm11/<path:subpath>", methods=["POST", "GET"])
def catch_all(subpath):
    print(f"[PASS] {subpath}")
    return ""


if __name__ == "__main__":
    print("Spirit Stones Offline Server")
    print("Port 5000 — point APK to 127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
