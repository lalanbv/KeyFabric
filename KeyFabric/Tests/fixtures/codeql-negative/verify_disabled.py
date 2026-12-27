"""CodeQL negative fixture for static analysis only; never executed."""

import os
from flask import Flask, request


app = Flask(__name__)


@app.route("/")
def unsafe_route():
    os.system(request.args.get("Command", ""))
    return eval(request.args.get("Expression", ""))
