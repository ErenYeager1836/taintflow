"""A deliberately vulnerable Flask app for demonstrating taintflow. Do not deploy."""
import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, redirect, render_template_string, request

import storage

app = Flask(__name__)


def get_db():
    return sqlite3.connect("app.db")


@app.route("/user")
def user():
    name = request.args.get("name", "")
    query = f"SELECT * FROM users WHERE name = '{name}'"
    return str(get_db().cursor().execute(query).fetchall())


@app.route("/user/safe")
def user_safe():
    name = request.args.get("name", "")
    return str(get_db().execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall())


@app.route("/ping")
def ping():
    host = request.args["host"]
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/ping/safe")
def ping_safe():
    host = request.args["host"]
    return subprocess.check_output(["ping", "-c", "1", host])


@app.route("/hello/<name>")
def hello(name):
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/fetch", methods=["POST"])
def fetch():
    url = request.get_json()["url"]
    return requests.get(url, timeout=5).text


@app.route("/download")
def download():
    filename = request.args.get("file")
    return storage.read_report(filename)


@app.route("/session", methods=["POST"])
def restore_session():
    return str(pickle.loads(request.data))


@app.route("/config", methods=["POST"])
def config():
    unsafe = yaml.load(request.data, Loader=yaml.Loader)
    safe = yaml.load(request.data, Loader=yaml.SafeLoader)
    return str(unsafe) + str(safe)


@app.route("/next")
def next_page():
    return redirect(request.args.get("next", "/"))


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "0")
    limit = int(request.args.get("limit", "10"))
    print(eval(str(limit)))  # sanitized by int(): not reported
    return str(eval(expr))
