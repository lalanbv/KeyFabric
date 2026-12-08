import base64
import hmac
import json
import re
import sys
import unicodedata
from pathlib import Path


CONTRACT = Path(__file__).resolve().parents[2] / "Contracts" / "keyfabric" / "0"


class Rejected(Exception):
    pass


def unique_object(pairs):
    result = {}
    for field, value in pairs:
        if field in result:
            raise Rejected("BAD_REQUEST")
        result[field] = value
    return result


def reject_constant(_token):
    raise Rejected("BAD_REQUEST")


def check_depth(text, maximum):
    depth = 0
    in_string = escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in "{[":
            depth += 1
            if depth > maximum:
                raise Rejected("BAD_REQUEST")
        elif character in "}]":
            depth -= 1
            if depth < 0:
                raise Rejected("BAD_REQUEST")


def check_value(value, rule, types=None):
    rule_type = rule["type"]
    if value is None and rule.get("nullable", False):
        return
    if rule_type == "integer":
        if type(value) is not int or not rule["minimum"] <= value <= rule["maximum"]:
            raise Rejected("BAD_REQUEST")
        return
    if rule_type == "boolean":
        if type(value) is not bool:
            raise Rejected("BAD_REQUEST")
        return
    if rule_type == "array":
        if type(value) is not list or not rule["minItems"] <= len(value) <= rule["maxItems"]:
            raise Rejected("BAD_REQUEST")
        for item in value:
            check_value(item, rule["items"], types)
        if rule["uniqueItems"] and len(set(value)) != len(value):
            raise Rejected("BAD_REQUEST")
        return
    if rule_type == "taggedObject":
        variant = select_variant(value, rule)
        discriminator = rule["discriminator"]
        fields = dict(variant["fields"])
        if value.keys() != fields.keys() | {discriminator}:
            raise Rejected("BAD_REQUEST")
        for field, type_name in fields.items():
            check_value(value[field], types[type_name], types)
        return
    if rule_type != "string":
        raise ValueError("unsupported schema type")
    if not isinstance(value, str):
        raise Rejected("BAD_REQUEST")
    if "pattern" in rule and re.fullmatch(rule["pattern"], value) is None:
        raise Rejected("BAD_REQUEST")
    if "tags" in rule and value not in rule["tags"]:
        raise Rejected("BAD_REQUEST")
    if "maxDecimal" in rule and int(value) > int(rule["maxDecimal"]):
        raise Rejected("BAD_REQUEST")
    if "maxUtf8Bytes" in rule:
        try:
            byte_length = len(value.encode("utf-8"))
        except UnicodeEncodeError:
            raise Rejected("BAD_REQUEST") from None
        if not rule.get("minUtf8Bytes", 0) <= byte_length <= rule["maxUtf8Bytes"]:
            raise Rejected("BAD_REQUEST")
    if rule.get("excludeControlsAndBidi", False) and any(is_control_or_bidi(char) for char in value):
        raise Rejected("BAD_REQUEST")


def is_control_or_bidi(char):
    code = ord(char)
    return (
        unicodedata.category(char) == "Cc"
        or code == 0x061C
        or 0x200E <= code <= 0x200F
        or 0x202A <= code <= 0x202E
        or 0x2066 <= code <= 0x2069
    )


def select_variant(value, rule):
    discriminator = rule["discriminator"]
    variants = rule["variants"]
    if not isinstance(value, dict) or not isinstance(kind := value.get(discriminator), str) or kind not in variants:
        raise Rejected("BAD_REQUEST")
    return variants[kind]


def read_frame_text(prefix, body, frame):
    if len(prefix) != frame["lengthBytes"]:
        raise Rejected("BAD_REQUEST")
    declared = int.from_bytes(prefix, "big")
    if declared > frame["maxBodyBytes"]:
        raise Rejected("LIMIT_EXCEEDED")
    if declared < frame["minBodyBytes"] or declared != len(body):
        raise Rejected("BAD_REQUEST")
    if not (body.startswith(b"{") and body.endswith(b"}")):
        raise Rejected("BAD_REQUEST")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise Rejected("BAD_REQUEST") from None
    check_depth(text, frame["maxJsonDepth"])
    return text


def read_frame(prefix, body, frame, *, parse_int=int):
    text = read_frame_text(prefix, body, frame)
    try:
        return json.loads(
            text,
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
            parse_int=parse_int,
        )
    except ValueError:
        raise Rejected("BAD_REQUEST") from None


def decode(prefix, body, schema):
    request = read_frame(prefix, body, schema["frame"])
    envelope = schema["request"]
    if not isinstance(request, dict) or request.keys() != envelope.keys():
        raise Rejected("BAD_REQUEST")
    method = request["method"]
    if not isinstance(method, str) or method not in schema["methods"]:
        raise Rejected("BAD_REQUEST")
    method_schema = schema["methods"][method]
    params = request["params"]
    fields = dict(method_schema["fields"])
    if not isinstance(params, dict) or params.keys() != fields.keys():
        raise Rejected("BAD_REQUEST")
    for field, type_name in envelope.items():
        if type_name not in ("method", "methodParams"):
            check_value(request[field], schema["types"][type_name])
    for field, type_name in fields.items():
        check_value(params[field], schema["types"][type_name], schema["types"])
    return request, method_schema


def encode_value(value, rule, types):
    encoding = rule["encoding"]
    if encoding == "id16":
        return base64.urlsafe_b64decode(value + "==")
    if encoding == "u64be":
        return int(value).to_bytes(8, "big")
    if encoding == "u32be":
        return value.to_bytes(4, "big")
    if encoding == "tag8":
        return bytes([rule["tags"][value]])
    if encoding == "bool8":
        return bytes([int(value)])
    if encoding == "tag-set8":
        tags = rule["items"]["tags"]
        return bytes([len(value), *sorted(tags[item] for item in value)])
    if encoding == "tagged-object":
        variant = select_variant(value, rule)
        fields = (encode_value(value[field], types[type_name], types) for field, type_name in variant["fields"])
        return bytes([variant["tag"]]) + b"".join(fields)
    if encoding in ("lp16-ascii", "lp16-utf8"):
        data = value.encode("ascii" if encoding == "lp16-ascii" else "utf-8")
        return len(data).to_bytes(2, "big") + data
    raise ValueError("unsupported canonical encoding")


def evaluate(prefix, body, schema, mac_key):
    try:
        request, method = decode(prefix, body, schema)
    except Rejected as rejected:
        return {"error": str(rejected)}
    result = {"method": request["method"]}
    if "tag" not in method:
        return result
    canonical = schema["canonicalWrite"]
    types = schema["types"]
    parts = [bytes.fromhex(canonical["domainHex"])]
    for field in canonical["identityOrder"]:
        parts.append(encode_value(request[field], types[schema["request"][field]], types))
    (seq_name, seq_type), *fields = method["fields"]
    params = request["params"]
    parts.extend((encode_value(params[seq_name], types[seq_type], types), bytes([method["tag"]])))
    parts.extend(encode_value(params[field], types[type_name], types) for field, type_name in fields)
    data = b"".join(parts)
    result["canonicalHex"] = data.hex()
    result["macHex"] = hmac.digest(mac_key, data, "sha256").hex()
    return result


def fixture_bytes(vector):
    prefix = bytes.fromhex(vector["prefixHex"])
    if "bodyHex" in vector:
        body = bytes.fromhex(vector["bodyHex"])
    else:
        body = vector["body"].encode("utf-8")
    if padding := vector.get("padAfterOpen", 0):
        body = body[:1] + b" " * padding + body[1:]
    return prefix, body


def main():
    schema = json.loads((CONTRACT / "request-schema.json").read_text(encoding="utf-8"))
    fixtures = json.loads((CONTRACT / "request-vectors.json").read_text(encoding="utf-8"))
    vectors = fixtures["vectors"]
    if schema["revision"] != fixtures["revision"] or not vectors:
        print("Python: incompatible or empty fixture set", file=sys.stderr)
        return 1
    mac_key = bytes.fromhex(fixtures["testMacKeyHex"])
    mismatches = 0
    for vector in vectors:
        prefix, body = fixture_bytes(vector)
        if evaluate(prefix, body, schema, mac_key) != vector["expect"]:
            print(f"Python: mismatch in {vector['name']}", file=sys.stderr)
            mismatches += 1
    print(f"Python: {len(vectors) - mismatches}/{len(vectors)} request vectors passed")
    return int(mismatches > 0)


if __name__ == "__main__":
    sys.exit(main())
