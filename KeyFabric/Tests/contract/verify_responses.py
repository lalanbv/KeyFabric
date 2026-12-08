import base64
import json
import re
import sys
import unicodedata
from json.decoder import scanstring

from verify_requests import (
    CONTRACT,
    Rejected,
    check_value,
    fixture_bytes,
    read_frame,
    read_frame_text,
    reject_constant,
    unique_object,
)


REVISION = "credential-responses-4"
JSON_WHITESPACE = re.compile(r"[ \t\r\n]*")


def require_fields(value, fields):
    if not isinstance(value, dict) or value.keys() != set(fields):
        raise Rejected("BAD_REQUEST")


def read_error(value, fields, allowed):
    require_fields(value, fields)
    code = value["code"]
    if not isinstance(code, str) or code not in allowed:
        raise Rejected("BAD_REQUEST")
    return code


def check_context(context, schema, types):
    methods = schema["methods"]
    method_name = context.get("method") if isinstance(context, dict) else None
    if not isinstance(method_name, str) or method_name not in methods:
        raise Rejected("BAD_REQUEST")
    method = methods[method_name]
    fields = {"method", "id"}
    if method["success"] in ("complete", "operationStatus"):
        fields.add("seq")
    if method["success"] == "operationStatus":
        fields.add("originalMethod")
    if method["success"] == "slot":
        fields.add("target")
    if method["success"] == "keyRead":
        fields.update(schema["keyRead"]["match"].values())

    method_with_settings = context.get("originalMethod", method_name)
    if not isinstance(method_with_settings, str):
        raise Rejected("BAD_REQUEST")
    settings_fields = schema["settingsProjection"]["settingContext"].get(method_with_settings)
    if settings_fields is not None:
        fields.add("settings")

    require_fields(context, fields)
    if settings_fields is not None:
        check_settings_object(context["settings"], settings_fields, types)
    check_value(context["id"], types["positiveU64"])
    if "seq" in fields:
        check_value(context["seq"], types["positiveU64"])
    if "originalMethod" in fields:
        original_method = context["originalMethod"]
        if not isinstance(original_method, str) or "receipt" not in methods.get(original_method, {}):
            raise Rejected("BAD_REQUEST")
    if "target" in fields:
        target = context["target"]
        target_fields = schema["slot"]["target"]
        require_fields(target, target_fields)
        for field, type_name in target_fields.items():
            check_value(target[field], types[type_name])
    if method["success"] == "keyRead":
        for result_field, context_field in schema["keyRead"]["match"].items():
            type_name = schema["objects"]["keyRead"][result_field]
            check_value(context[context_field], types[type_name])
    return method


def read_integer(token):
    if token == "-0":
        raise Rejected("BAD_REQUEST")
    return int(token)


def is_forbidden_display_character(character):
    code = ord(character)
    return (
        unicodedata.category(character) == "Cc"
        or code in (0x061C, 0x200E, 0x200F)
        or 0x202A <= code <= 0x202E
        or 0x2066 <= code <= 0x2069
    )


def check_display_text(value, maximum):
    if not isinstance(value, str):
        raise Rejected("BAD_REQUEST")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise Rejected("BAD_REQUEST") from None
    if size > maximum or any(is_forbidden_display_character(char) for char in value):
        raise Rejected("BAD_REQUEST")


def check_capabilities(values, slot_schema):
    allowed = slot_schema["capabilities"]
    if not isinstance(values, list) or any(
        not isinstance(value, str) or value not in allowed for value in values
    ):
        raise Rejected("BAD_REQUEST")
    capabilities = set(values)
    if len(capabilities) != len(values) or "inspect" not in capabilities:
        raise Rejected("BAD_REQUEST")
    for capability, dependencies in slot_schema["capabilityDependencies"].items():
        if capability in capabilities and not capabilities.issuperset(dependencies):
            raise Rejected("BAD_REQUEST")


def check_lease(lease, state, slot_schema, types):
    if state != "leased":
        if lease is not None:
            raise Rejected("BAD_REQUEST")
        return
    relation = lease.get("relation") if isinstance(lease, dict) else None
    variants = slot_schema["lease"]
    if not isinstance(relation, str) or relation not in variants:
        raise Rejected("BAD_REQUEST")
    fields = variants[relation]
    require_fields(lease, fields)
    for field, type_name in fields.items():
        check_value(lease[field], types[type_name])


def check_slot_revisions(slot):
    revision = int(slot["rev"])
    credential = slot["credentialRev"]
    admitted = slot["lastAdmittedCredentialRev"]
    if int(slot["policyRev"]) > revision:
        raise Rejected("BAD_REQUEST")
    if (credential is None) != (slot["state"] == "blocked"):
        raise Rejected("BAD_REQUEST")
    if credential is not None and int(credential) > revision:
        raise Rejected("BAD_REQUEST")
    if admitted is not None and int(admitted) > (
        revision if credential is None else int(credential)
    ):
        raise Rejected("BAD_REQUEST")


def decode_slot(slot, target, schema, types):
    fields = schema["objects"]["slot"]
    require_fields(slot, fields)
    if any(slot[field] != value for field, value in target.items()):
        raise Rejected("BAD_REQUEST")

    for field, type_name in fields.items():
        value = slot[field]
        if type_name.endswith("?") and value is None:
            continue
        type_name = type_name.removesuffix("?")
        if type_name in ("capabilities", "lease"):
            continue
        if type_name == "displayText":
            check_display_text(value, types[type_name]["maxUtf8Bytes"])
        elif type_name == "boolean":
            if type(value) is not bool:
                raise Rejected("BAD_REQUEST")
        else:
            check_value(value, types[type_name])

    slot_schema = schema["slot"]
    check_capabilities(slot["capabilities"], slot_schema)
    check_lease(slot["lease"], slot["state"], slot_schema, types)
    check_slot_revisions(slot)
    return {"kind": "slot"}


def check_settings_object(value, fields, types):
    require_fields(value, fields)
    for field, type_name in fields.items():
        if type_name.endswith("?") and value[field] is None:
            continue
        check_value(value[field], types[type_name.removesuffix("?")], types)


def validate_setting(value, schema, types):
    check_settings_object(value, schema["objects"]["setting"], types)
    has_binding = value["bindingId"] is not None
    if (value["providerId"] is not None) != has_binding or (value["endpointId"] is not None) != has_binding:
        raise Rejected("BAD_REQUEST")
    if value["credentialRelation"] == "target" and not has_binding:
        raise Rejected("BAD_REQUEST")


def decode_settings_result(result, context, method, schema, types):
    success = method["success"]
    settings = context["settings"]
    if success == "setting":
        validate_setting(result, schema, types)
        if result["settingId"] != settings["settingId"]:
            raise Rejected("BAD_REQUEST")
        return {"kind": success}

    page_schema = schema["objects"][success]
    require_fields(result, page_schema)
    items = result["items"]
    next_cursor = result["nextCursor"]
    check_value(next_cursor, types[page_schema["nextCursor"]], types)
    if not isinstance(items, list) or len(items) > settings["limit"]:
        raise Rejected("BAD_REQUEST")
    if next_cursor is not None and (not items or next_cursor == settings["cursor"]):
        raise Rejected("BAD_REQUEST")
    if success == "settingModelsPage" and result["settingId"] != settings["settingId"]:
        raise Rejected("BAD_REQUEST")

    item_type = page_schema["items"].removesuffix("[]")
    ids = []
    id_field = schema["settingsProjection"]["pageIds"][success]
    for item in items:
        if item_type == "setting":
            validate_setting(item, schema, types)
        else:
            check_settings_object(item, schema["objects"][item_type], types)
        ids.append(base64.urlsafe_b64decode(item[id_field] + "=="))
    if any(previous >= following for previous, following in zip(ids, ids[1:])):
        raise Rejected("BAD_REQUEST")
    return {"kind": success}


def decode_result(result, context, method, schema, types):
    if method["success"] == "bound":
        require_fields(result, schema["objects"]["bound"])
        return {"kind": "bound"}
    if method["success"] == "slot":
        return decode_slot(result, context["target"], schema, types)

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
    original = schema["methods"][original_method]
    fields = original["receipt"]
    if "settingId" not in fields:
        check_settings_object(write_result, fields, types)
        return {"kind": "complete", **write_result}

    settings = context.get("settings", {})
    if "receiptFieldsByChangeKind" in original:
        fields = fields | original["receiptFieldsByChangeKind"].get(settings["changeKind"], {})
    check_settings_object(write_result, fields, types)
    if original_method == "CopySetting" and write_result["settingId"] == settings["settingId"]:
        raise Rejected("BAD_REQUEST")
    if original_method == "UpdateOwnSetting" and write_result["settingId"] != settings["settingId"]:
        raise Rejected("BAD_REQUEST")
    return {"kind": "settingComplete"}


class ResponseDecoder:
    """Read an envelope with method-specific result handling."""

    def __init__(self, text):
        self.text = text
        self.offset = 0

    def take(self, token):
        self.offset = JSON_WHITESPACE.match(self.text, self.offset).end()
        if not self.text.startswith(token, self.offset):
            return False
        self.offset += len(token)
        return True

    def require(self, token):
        if not self.take(token):
            raise Rejected("BAD_REQUEST")

    def read_string(self):
        self.require('"')
        try:
            value, self.offset = scanstring(self.text, self.offset, True)
        except ValueError:
            raise Rejected("BAD_REQUEST") from None
        return value

    def read_object(self, readers):
        self.require("{")
        fields = {}
        while True:
            name = self.read_string()
            if name not in readers or name in fields:
                raise Rejected("BAD_REQUEST")
            self.require(":")
            fields[name] = readers[name]()
            if self.take("}"):
                return fields
            self.require(",")


def evaluate_key_read(text, context, method, schema, types):
    decoder = ResponseDecoder(text)
    key_fields = schema["objects"]["keyRead"]

    def validate_key():
        check_value(decoder.read_string(), types[key_fields["apiKey"]])

    def read_key_result():
        result = decoder.read_object({
            "credentialRev": decoder.read_string,
            "apiKey": validate_key,
        })
        require_fields(result, key_fields)
        for result_field, context_field in schema["keyRead"]["match"].items():
            check_value(result[result_field], types[key_fields[result_field]])
            if result[result_field] != context[context_field]:
                raise Rejected("BAD_REQUEST")
        return {"kind": "keyRead"}

    def read_key_error():
        allowed = schema["sharedErrorCodes"] + method["errorCodes"]
        error = decoder.read_object({"code": decoder.read_string})
        code = read_error(error, schema["objects"]["topLevelError"], allowed)
        return {"kind": "error", "code": code}

    response = decoder.read_object({
        "id": decoder.read_string,
        "result": read_key_result,
        "error": read_key_error,
    })
    if decoder.offset != len(text) or response.get("id") != context["id"]:
        raise Rejected("BAD_REQUEST")
    envelope = schema["envelope"]
    if response.keys() == envelope["failure"].keys():
        return response["error"]
    require_fields(response, envelope["success"])
    return response["result"]


def evaluate_settings_read(text, context, method, schema, types):
    response = ResponseDecoder(text)
    decoder = json.JSONDecoder(
        object_pairs_hook=unique_object, parse_constant=reject_constant, parse_int=read_integer
    )

    def read_value(maximum=None):
        start = JSON_WHITESPACE.match(text, response.offset).end()
        try:
            value, response.offset = decoder.raw_decode(text, start)
        except ValueError:
            raise Rejected("BAD_REQUEST") from None
        if maximum is not None and len(text[start:response.offset].encode("utf-8")) > maximum:
            raise Rejected("BAD_REQUEST")
        return value

    page_schema = schema["settingsProjection"]
    page_limit = page_schema["maxPageResultBytes"] if method["success"] in page_schema["pageIds"] else None
    envelope = response.read_object({
        "id": response.read_string,
        "result": lambda: read_value(page_limit),
        "error": read_value,
    })
    if response.offset != len(text) or envelope.get("id") != context["id"]:
        raise Rejected("BAD_REQUEST")
    if envelope.keys() == schema["envelope"]["failure"].keys():
        errors = schema["sharedErrorCodes"]
        if context["settings"].get("cursor") is not None:
            errors = errors + method["errorCodes"]
        code = read_error(envelope["error"], schema["objects"]["topLevelError"], errors)
        return {"kind": "error", "code": code}
    require_fields(envelope, schema["envelope"]["success"])
    return decode_settings_result(envelope["result"], context, method, schema, types)


def evaluate(prefix, body, context, request_schema, response_schema):
    types = request_schema["types"] | response_schema["types"]
    method = check_context(context, response_schema, types)
    try:
        if method["success"] == "keyRead":
            text = read_frame_text(prefix, body, request_schema["frame"])
            return evaluate_key_read(text, context, method, response_schema, types)
        if method["success"] in ("setting", "settingsPage", "settingModelsPage"):
            text = read_frame_text(prefix, body, request_schema["frame"])
            return evaluate_settings_read(text, context, method, response_schema, types)
        response = read_frame(prefix, body, request_schema["frame"], parse_int=read_integer)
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
