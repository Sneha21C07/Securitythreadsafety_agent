import os
import pickle
import shlex
import subprocess

import jwt
import requests
from django.shortcuts import redirect as django_redirect
from django.utils.safestring import mark_safe
from django.views.decorators.csrf import csrf_exempt
from flask import Flask, redirect, render_template_string, request, send_file
from markupsafe import escape
from werkzeug.utils import secure_filename

app = Flask(__name__)


@app.route("/fetch")
def fetch():
    target = request.args.get("url")
    # ruleid: python-ssrf-tainted-url
    return requests.get(target).text


@app.route("/fetch-fixed")
def fetch_fixed():
    item = request.args.get("id")
    # ok: python-ssrf-tainted-url
    return requests.get("https://api.internal/items", params={"id": item}).text


@app.route("/download")
def download():
    name = request.args["name"]
    # ruleid: python-path-traversal-tainted-file
    return send_file(os.path.join("/data", name))


@app.route("/download-safe")
def download_safe():
    name = secure_filename(request.args["name"])
    # ok: python-path-traversal-tainted-file
    return send_file(os.path.join("/data", name))


@app.route("/next")
def go_next():
    # ruleid: python-open-redirect-tainted
    return redirect(request.args.get("next"))


@app.route("/home")
def go_home():
    # ok: python-open-redirect-tainted
    return redirect("/home")


@app.route("/ping")
def ping():
    host = request.form["host"]
    # ruleid: python-command-injection-tainted
    subprocess.run("ping -c 1 " + host, shell=True)
    # ok: python-command-injection-tainted
    subprocess.run("ping -c 1 " + shlex.quote(host), shell=True)
    # ruleid: python-command-injection-tainted
    os.system("nslookup " + host)


@app.route("/user")
def user(cursor):
    name = request.args.get("name")
    # ruleid: python-sql-injection-tainted
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
    # ok: python-sql-injection-tainted
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))


@app.route("/calc")
def calc():
    # ruleid: python-code-injection-tainted
    return str(eval(request.args.get("expr")))


@app.route("/hello")
def hello():
    template = "Hello " + request.args.get("name", "")
    # ruleid: python-ssti-tainted
    return render_template_string(template)


@app.route("/hello-safe")
def hello_safe():
    # ok: python-ssti-tainted
    return render_template_string("Hello {{ name }}", name=request.args.get("name", ""))


def comment_view(request):
    text = request.GET.get("text")
    # ruleid: python-xss-mark-safe-tainted
    unsafe = mark_safe(text)
    # ok: python-xss-mark-safe-tainted
    safe = mark_safe(escape(text))
    # ruleid: python-open-redirect-tainted
    return django_redirect(request.GET.get("next"))


@app.route("/restore", methods=["POST"])
def restore():
    # ruleid: python-insecure-deserialization-tainted
    return pickle.loads(request.get_data())


def read_token(token, key):
    # ruleid: python-jwt-signature-not-verified
    claims = jwt.decode(token, key, options={"verify_signature": False})
    # ok: python-jwt-signature-not-verified
    verified = jwt.decode(token, key, algorithms=["HS256"])
    return claims, verified


# ruleid: python-django-csrf-exempt
@csrf_exempt
def webhook(request):
    return None


if __name__ == "__main__":
    # ruleid: python-flask-debug-enabled
    app.run(host="0.0.0.0", debug=True)
    # ok: python-flask-debug-enabled
    app.run(host="127.0.0.1", debug=False)
