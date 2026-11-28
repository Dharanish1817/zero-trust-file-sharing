import streamlit as st
import sqlite3, hashlib, hmac, os, time, jwt
from pathlib import Path
DB="files.db"
def connect():
    c=sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY, owner TEXT, name TEXT, data BLOB, digest TEXT)")
    return c
def token(user,role,key):
    return jwt.encode({"sub":user,"role":role,"exp":int(time.time())+900},key,algorithm="HS256")
def allowed(claims,owner):
    return claims["sub"]==owner or claims["role"]=="admin"
def integrity(data,digest):
    return hmac.compare_digest(hashlib.sha256(data).hexdigest(),digest)
def main():
    st.title("Secure file sharing demo")
    key=os.environ.get("JWT_SECRET")
    if not key or len(key)<32: st.error("Configure JWT_SECRET (32+ characters)");st.stop()
    user=st.text_input("Username")
    password=st.text_input("Password",type="password")
    if st.button("Login"):
        for role in ("user","admin"):
            expected=os.getenv(role.upper()+"_PASSWORD")
            if user==role and expected and hmac.compare_digest(password,expected):
                st.session_state["token"]=token(user,role,key)
    if st.button("Logout"): st.session_state.pop("token",None)
    try: claims=jwt.decode(st.session_state.get("token",""),key,algorithms=["HS256"],options={"require":["exp","sub","role"]})
    except jwt.InvalidTokenError: st.stop()
    with connect() as c:
        f=st.file_uploader("Upload")
        if f and st.button("Save"):
            data=f.getvalue()
            if len(data)>5_000_000: st.error("File too large")
            else: c.execute("INSERT INTO files(owner,name,data,digest) VALUES(?,?,?,?)",(claims["sub"],Path(f.name).name,data,hashlib.sha256(data).hexdigest()))
        for i,owner,name,data,digest in c.execute("SELECT id,owner,name,data,digest FROM files"):
            if allowed(claims,owner):
                if integrity(data,digest): st.download_button(name,data,file_name=name,key=str(i))
                else: st.error("Integrity failure")
if __name__=="__main__": main()
