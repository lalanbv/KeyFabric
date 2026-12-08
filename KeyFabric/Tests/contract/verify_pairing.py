import base64
import binascii
import json
import sys

from verify_requests import CONTRACT, Rejected, check_value, read_frame


REVISION = "pairing-materials-1"
MATERIAL_NAMES = {
    "registry": "Registry",
    "locator": "DirectedTarget",
    "offer": "PairingOffer",
    "approval": "PairingApproval",
    "binding": "BindingConfirmation",
}


def read_unsigned(token):
    if token.startswith("-"):
        raise Rejected("BAD_REQUEST")
    return int(token)


def decode_base64url(value):
    try:
        data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except binascii.Error:
        raise Rejected("BAD_REQUEST") from None
    if base64.urlsafe_b64encode(data).decode("ascii").rstrip("=") != value:
        raise Rejected("BAD_REQUEST")
    return data


def decode_material(body, material, schema):
    frame = {
        "lengthBytes": 4,
        "minBodyBytes": 1,
        "maxBodyBytes": material["maxBytes"],
        "maxJsonDepth": schema["maxJsonDepth"],
    }
    record = read_frame(len(body).to_bytes(4, "big"), body, frame, parse_int=read_unsigned)
    required = material["fields"]
    fields = required | material.get("optionalFields", {})
    if not isinstance(record, dict) or not required.keys() <= record.keys() <= fields.keys():
        raise Rejected("BAD_REQUEST")

    for field, value in record.items():
        rule = schema["types"][fields[field]]
        check_value(value, rule)
        if rule.get("encoding") == "base64url-unpadded":
            data = decode_base64url(value)
            if not rule["minDecodedBytes"] <= len(data) <= rule["maxDecodedBytes"]:
                raise Rejected("BAD_REQUEST")
        if fields[field] == "baseUrl":
            prefix = rule["prefix"]
            if (
                not value.startswith(prefix)
                or not value[len(prefix):].partition("/")[0]
                or any(character in value for character in rule["forbiddenCharacters"])
            ):
                raise Rejected("BAD_REQUEST")

    if "capabilities" in record:
        capabilities = set(record["capabilities"])
        for capability, dependencies in schema["capabilityDependencies"].items():
            if capability in capabilities and not capabilities.issuperset(dependencies):
                raise Rejected("BAD_REQUEST")
    return record


def require_match(left, right, fields):
    if any(left[field] != right[field] for field in fields):
        raise Rejected("FORBIDDEN")


def check_association(materials, registry_name, expected_target, schema):
    registry = materials.get("registry")
    if registry is not None:
        instance_hex = decode_base64url(registry["instanceId"]).hex()
        if registry_name != instance_hex + ".json":
            raise Rejected("BAD_REQUEST")

    rules = schema["association"]
    location_fields = rules["locationFields"]
    target_fields = rules["targetFields"]
    located = [value for name, value in materials.items() if name != "registry"]
    for material in located:
        require_match(material, located[0], location_fields)
        if expected_target is not None:
            require_match(material, expected_target, [field for field in target_fields if field in material])

    offer = materials.get("offer")
    approval = materials.get("approval")
    binding = materials.get("binding")
    if offer is not None:
        for material in (approval, binding):
            if material is not None:
                require_match(material, offer, rules["offerFields"])
    if approval is None:
        return
    if binding is not None:
        require_match(binding, approval, rules["bindingToApproval"])
    elif set(approval["capabilities"]).intersection(rules["bindingRequiredFor"]):
        raise Rejected("FORBIDDEN")


def material_bytes(document):
    if ("body" in document) == ("bodyHex" in document):
        raise ValueError("exactly one body is required")
    if "body" in document:
        data = document["body"].encode("utf-8")
    else:
        data = bytes.fromhex(document["bodyHex"])
    padding = document.get("padAfterOpen", 0)
    return data[:1] + b" " * padding + data[1:]


def evaluate(vector, schema):
    documents = vector["documents"]
    registry_name = vector.get("registryName")
    expected_target = vector.get("expectedTarget")
    if not documents or ("registry" in documents) != (registry_name is not None):
        raise ValueError("fixture requires at least one material and its registry filename, if applicable")
    if expected_target is not None:
        if set(documents) == {"registry"} or expected_target.keys() != set(schema["association"]["targetFields"]):
            raise ValueError("fixture expectedTarget requires location material and a full target tuple")
        for field, value in expected_target.items():
            rule = "profileId" if field == "profileId" else "id16"
            check_value(value, schema["types"][rule])

    try:
        materials = {
            name: decode_material(material_bytes(document), schema["materials"][MATERIAL_NAMES[name]], schema)
            for name, document in documents.items()
        }
        check_association(materials, registry_name, expected_target, schema)
    except Rejected as rejected:
        return {"kind": "invalid", "code": str(rejected)}
    return {"kind": "valid"}


def main():
    schema = json.loads((CONTRACT / "pairing-schema.json").read_text(encoding="utf-8"))
    fixtures = json.loads((CONTRACT / "pairing-vectors.json").read_text(encoding="utf-8"))
    vectors = fixtures["vectors"]
    if schema["revision"] != REVISION or fixtures["revision"] != REVISION or not vectors:
        print("Python: incompatible or empty pairing fixture set", file=sys.stderr)
        return 1

    mismatches = 0
    for vector in vectors:
        try:
            actual = evaluate(vector, schema)
        except (KeyError, TypeError, ValueError, Rejected):
            print(f"Python: invalid pairing fixture {vector['name']}", file=sys.stderr)
            mismatches += 1
            continue
        if actual != vector["expect"]:
            print(f"Python: mismatch in {vector['name']}", file=sys.stderr)
            mismatches += 1

    print(f"Python: {len(vectors) - mismatches}/{len(vectors)} pairing vectors passed")
    return int(mismatches > 0)


if __name__ == "__main__":
    sys.exit(main())
