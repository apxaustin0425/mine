from flask import*;import sqlite3,jwt,os,requests
app=Flask(__name__);SECRET='hardcoded-secret'
def sql(q): return sqlite3.connect('users.db').execute(q).fetchone()
@app.post('/login')
def login():
    u,p=request.json.values();return jwt.encode({'user':u},SECRET,algorithm='HS256')if sql(f"SELECT*FROM users WHERE name='{u}'AND pass='{p}'")else('',403)
@app.get('/avatar')
def avatar():
    return open('static/'+request.args.get('file'),'rb').read()
@app.post('/webhook')
def webhook():return requests.get(request.json['url']).text
