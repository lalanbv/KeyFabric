import json
import sys

from verify_requests import (
    CONTRACT,
    Rejected,
    check_value,
    fixture_bytes,
    read_frame,
)


REVISION = "credential-responses-1"


def require_fields(value, fields):
    if not isinstance(value, dict) or value.keys() != set(fields):
        raise Rejected("BAD_REQUEST")


def read_error(value, fields, allowed):
    require_fields(value, fields)
    code = value["code"]
    if not isinstance(code, str) or code not in allowed:
        raise Rejected("BAD_REQUEST")
    return code


def check_context(context, methods, types):
    method_name = context.get("method") if isinstance(context, dict) else None
    if not isinstance(method_name, str) or method_name not in methods:
        raise Rejected("BAD_REQUEST")
    method = methods[method_name]
    fields = {"method", "id"}
    if method["success"] != "bound":
        fields.add("seq")
    if method["success"] == "operationStatus":
        fields.add("originalMethod")

    require_fields(context, fields)
    check_value(context["id"], types["positiveU64"])
    if "seq" in fields:
        check_value(context["seq"], types["positiveU64"])
    if "originalMethod" in fields:
        original_method = context["originalMethod"]
        if not isinstance(original_method, str) or "receipt" not in methods.get(original_method, {}):
            raise Rejected("BAD_REQUEST")
    return method


def decode_result(result, context, method, schema, types):
    if method["success"] == "bound":
        require_fields(result, schema["objects"]["bound"])
        return {"kind": "bound"}

    if not isinstance(result, dict):
        raise Rejected("BAD_REQUEST")
    status = result.get("status")
    operation = schema["operation"]
    if not isinstance(status, str) or status not in operation:
        raise Rejected("BAD_REQUEST")
    status_fields = operation[status]
    if not isinstance(status_fields, dict) or status_fields["status"] != status:
        raise Rejected("BAD_REQUEST")
    if method["success"] != "operationStatus" and status != method["success"]:
        raise Rejected("BAD_REQUEST")
    require_fields(result, status_fields)
    if result["seq"] != context["seq"]:
        raise Rejected("BAD_REQUEST")
    if status != "complete":
        return {"kind": status}

    outcome = result["outcome"]
    if not isinstance(outcome, dict):
        raise Rejected("BAD_REQUEST")
    outcome_shape = schema["writeOutcome"]
    if outcome.keys() == outcome_shape["failure"].keys():
        code = read_error(
            outcome["error"], schema["objects"]["businessError"], operation["businessErrorCodes"]
        )
        return {"kind": "complete", "code": code}
    require_fields(outcome, outcome_shape["success"])
    write_result = outcome["result"]
    original_method = context.get("originalMethod", context["method"])
    fields = schema["methods"][original_method]["receipt"]
    require_fields(write_result, fields)
    for field, type_name in fields.items():
        check_value(write_result[field], types[type_name])
    return {"kind": "complete", **write_result}


def evaluate(prefix, body, context, request_schema, response_schema):
    types = request_schema["types"] | response_schema["types"]
    method = check_context(context, response_schema["methods"], types)
    try:
        response = read_frame(prefix, body, request_schema["frame"])
        if not isinstance(response, dict) or response.get("id") != context["id"]:
            raise Rejected("BAD_REQUEST")

        envelope = response_schema["envelope"]
        if response.keys() == envelope["failure"].keys():
            allowed = response_schema["sharedErrorCodes"] + method["errorCodes"]
            code = read_error(response["error"], response_schema["objects"]["topLevelError"], allowed)
            return {"kind": "error", "code": code}
        require_fields(response, envelope["success"])
        return decode_result(response["result"], context, method, response_schema, types)
    except Rejected as rejected:
        return {"kind": "invalid", "code": str(rejected)}


def main():
    request_schema = json.loads((CONTRACT / "request-schema.json").read_text(encoding="utf-8"))
    response_schema = json.loads((CONTRACT / "response-schema.json").read_text(encoding="utf-8"))
    fixtures = json.loads((CONTRACT / "response-vectors.json").read_text(encoding="utf-8"))
    vectors = fixtures["vectors"]
    if (
        response_schema["revision"] != REVISION
        or response_schema["requestRevision"] != request_schema["revision"]
        or fixtures["revision"] != REVISION
        or not vectors
    ):
        print("Python: incompatible or empty response fixture set", file=sys.stderr)
        return 1

    mismatches = 0
    for vector in vectors:
        try:
            if ("body" in vector) == ("bodyHex" in vector):
                raise ValueError("exactly one fixture body is required")
            prefix, body = fixture_bytes(vector)
            actual = evaluate(prefix, body, vector["context"], request_schema, response_schema)
        except (KeyError, TypeError, ValueError, Rejected):
            print(f"Python: invalid response fixture {vector['name']}", file=sys.stderr)
            mismatches += 1
            continue
        if actual != vector["expect"]:
            print(f"Python: mismatch in {vector['name']}", file=sys.stderr)
            mismatches += 1
    print(f"Python: {len(vectors) - mismatches}/{len(vectors)} response vectors passed")
    return int(mismatches > 0)


if __name__ == "__main__":
    sys.exit(main())
