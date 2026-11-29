"""Explicit local activation using the previously verified private Telegram chat."""
import json,os,re,stat
from pathlib import Path

ENV_PATH=Path("/root/projects/n8n-android-package/.env")
CHAT_PATH=Path("/root/projects/n8n-data/.last-telegram-chat-id")
OLD_RECEIVER_DIR=Path("/root/.local/state/eclipse-telegram-direct")
ACTIVATION={"version":1,"enabled":True,"use_existing_private_chat":True,
            "receiver_migration_approved":True,"correction_enabled":True}

def flags(state_dir):
    p=Path(state_dir)/"telegram_config.json"
    if not p.exists():return None
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_mode&0o077 or st.st_size>4096:
        raise ValueError("Unsafe Telegram activation file")
    d=json.loads(p.read_text())
    if d!=ACTIVATION:raise ValueError("Explicit receiver migration activation required")
    return d

def load(state_dir,env_path=ENV_PATH,chat_path=CHAT_PATH):
    if flags(state_dir) is None:return None
    p=Path(env_path);q=Path(chat_path)
    if not p.is_file() or p.stat().st_size>65536 or not q.is_file() or q.stat().st_size>128:
        raise ValueError("Saved private bot configuration unavailable")
    token=""
    for line in p.read_text().splitlines():
        k,sep,v=line.strip().partition("=")
        if sep and k.removeprefix("export ").strip()=="TELEGRAM_BOT_TOKEN":
            token=v.strip().strip('"').strip("'")
            break
    if not re.fullmatch(r"[0-9]{7,12}:[A-Za-z0-9_-]{30,}",token):
        raise ValueError("Invalid saved bot credential")
    chat=int(q.read_text().strip())
    if chat<=0:raise ValueError("Only the existing private chat is supported")
    return token,int(token.split(":",1)[0]),chat,chat
